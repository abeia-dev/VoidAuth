
package dev.voidauth.core;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import dev.voidauth.api.VoidAuthApi.VoidAuthAccountInfo;

import javax.sql.DataSource;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

public final class VoidAuthAccountStore implements AutoCloseable {

    /**
     * Thrown when a proved identity is denied entry by the first-login anti-conflict
     * rule: the nickname already belongs to an account whose first form is a
     * different Java form (pirata/Mojang/Ely.by) and the proved identity is not the
     * account holder's own staged link, switch, or provider pair (Mojang+Ely.by).
     * Callers treat this as a hard disconnect, never as a password-login prompt.
     */
    public static class FirstFormConflictException extends SQLException {
        private static final long serialVersionUID = 1L;

        public FirstFormConflictException(String message) {
            super(message);
        }
    }

    public static final String UNREGISTERED_HASH = "!unregistered";
    public static final String KIND_ELYBY = "ELYBY";

    private static final int SCHEMA_VERSION = 9;
    private static final int MAX_POOL_SIZE = 32;

    private static final Pattern NAME_PATTERN =
            Pattern.compile("[A-Za-z0-9_]{3,16}");

    private static final Pattern TAG_PATTERN =
            Pattern.compile("[0-9a-f]{64}");

    private final HikariDataSource pool;

    public enum IdentityKind {
        JAVA_PREMIUM,
        JAVA_OFFLINE,
        BEDROCK,
        /**
         * Verified against the Ely.by session server. The constant name matches
         * {@link #KIND_ELYBY}, so {@code name()} is the kind stored in the database.
         */
        ELYBY
    }

    public enum RenameResult {
        RENAMED,
        UNCHANGED,
        NOT_FOUND,
        NAME_TAKEN
    }

    public record TrustRecord(
            String ipTag,
            String credentialTag,
            long expiresAt
    ) {}

    public record RecoveryRecord(
            byte[] secretCipher,
            long lastCounter
    ) {
        public RecoveryRecord {
            secretCipher = Objects.requireNonNull(secretCipher).clone();
        }

        @Override
        public byte[] secretCipher() {
            return secretCipher.clone();
        }
    }

    public record VoidAuthPoolStatus(
            boolean closed,
            int active,
            int idle,
            int waiting
    ) {}

    @FunctionalInterface
    private interface SqlOperation<T> {
        T execute(Connection connection) throws SQLException;
    }

    @FunctionalInterface
    private interface RowMapper<T> {
        T map(ResultSet row) throws SQLException;
    }

    public static VoidAuthAccountStore sqlite(
            Path database,
            int poolSize
    ) throws IOException, SQLException {

        Objects.requireNonNull(database, "database");

        Path absolute = database.toAbsolutePath().normalize();

        if (absolute.getParent() != null) {
            Files.createDirectories(absolute.getParent());
        }

        return new VoidAuthAccountStore(
                "jdbc:sqlite:" + absolute,
                null,
                null,
                poolSize
        );
    }

    public VoidAuthAccountStore(
            String jdbcUrl,
            String username,
            String password,
            int poolSize
    ) throws SQLException {

        if (jdbcUrl == null || jdbcUrl.isBlank()
                || poolSize < 1 || poolSize > MAX_POOL_SIZE) {
            throw new IllegalArgumentException(
                    "Invalid database configuration"
            );
        }

        boolean sqlite = jdbcUrl.startsWith("jdbc:sqlite:");

        HikariConfig config = new HikariConfig();

        config.setJdbcUrl(jdbcUrl);
        config.setPoolName("VoidAuth-accounts");
        config.setMaximumPoolSize(sqlite ? 1 : poolSize);
        config.setMinimumIdle(1);
        config.setConnectionTimeout(10_000);
        config.setValidationTimeout(5_000);
        config.setIdleTimeout(60_000);
        config.setMaxLifetime(30L * 60_000);
        config.setAutoCommit(true);

        if (username != null) {
            config.setUsername(username);
        }

        if (password != null) {
            config.setPassword(password);
        }

        if (sqlite) {
            config.addDataSourceProperty("busy_timeout", "5000");
        }

        pool = new HikariDataSource(config);

        try {
            migrate();
        } catch (SQLException | RuntimeException ex) {
            pool.close();
            throw ex;
        }
    }

    // =========================================================
    // DATABASE HELPERS
    // =========================================================

    private static PreparedStatement prepare(
            Connection connection,
            String sql,
            Object... parameters
    ) throws SQLException {

        PreparedStatement statement =
                connection.prepareStatement(sql);

        try {
            for (int i = 0; i < parameters.length; i++) {
                Object value = parameters[i];

                if (value instanceof UUID uuid) {
                    statement.setString(i + 1, uuid.toString());
                } else if (value instanceof byte[] bytes) {
                    statement.setBytes(i + 1, bytes);
                } else {
                    statement.setObject(i + 1, value);
                }
            }

            return statement;

        } catch (SQLException | RuntimeException ex) {
            try {
                statement.close();
            } catch (SQLException closeError) {
                ex.addSuppressed(closeError);
            }

            throw ex;
        }
    }

    private static int execute(
            Connection connection,
            String sql,
            Object... parameters
    ) throws SQLException {

        try (PreparedStatement statement =
                     prepare(connection, sql, parameters)) {

            return statement.executeUpdate();
        }
    }

    private static <T> Optional<T> query(
            Connection connection,
            String sql,
            RowMapper<T> mapper,
            Object... parameters
    ) throws SQLException {

        try (PreparedStatement statement =
                     prepare(connection, sql, parameters);
             ResultSet row = statement.executeQuery()) {

            return row.next()
                    ? Optional.ofNullable(mapper.map(row))
                    : Optional.empty();
        }
    }

    private static boolean exists(
            Connection connection,
            String sql,
            Object... parameters
    ) throws SQLException {

        return query(
                connection,
                sql,
                row -> true,
                parameters
        ).orElse(false);
    }

    private <T> T read(
            SqlOperation<T> operation
    ) throws SQLException {

        try (Connection connection = pool.getConnection()) {
            return operation.execute(connection);
        }
    }

    private <T> T transaction(
            SqlOperation<T> operation
    ) throws SQLException {

        try (Connection connection = pool.getConnection()) {

            connection.setAutoCommit(false);

            try {
                T result = operation.execute(connection);
                connection.commit();
                return result;

            } catch (SQLException | RuntimeException ex) {

                try {
                    connection.rollback();
                } catch (SQLException rollbackError) {
                    ex.addSuppressed(rollbackError);
                }

                throw ex;
            }
        }
    }

    private boolean booleanTransaction(
            SqlOperation<Boolean> operation
    ) throws SQLException {

        try (Connection connection = pool.getConnection()) {

            connection.setAutoCommit(false);

            try {
                boolean result = operation.execute(connection);

                if (result) {
                    connection.commit();
                } else {
                    connection.rollback();
                }

                return result;

            } catch (SQLException | RuntimeException ex) {

                try {
                    connection.rollback();
                } catch (SQLException rollbackError) {
                    ex.addSuppressed(rollbackError);
                }

                throw ex;
            }
        }
    }

    private static boolean isDuplicate(SQLException ex) {

        for (SQLException current = ex;
             current != null;
             current = current.getNextException()) {

            int code = current.getErrorCode();
            String state = current.getSQLState();

            if (code == 1062
                    || code == 1555
                    || code == 2067
                    || "23505".equals(state)) {
                return true;
            }

            String message = current.getMessage();

            if (code == 19 && message != null) {
                String normalized =
                        message.toLowerCase(Locale.ROOT);

                if (normalized.contains("unique")
                        || normalized.contains("primary key")) {
                    return true;
                }
            }
        }

        return false;
    }

    private static boolean validName(String name) {
        return name != null
                && NAME_PATTERN.matcher(name).matches();
    }

    private static boolean validTag(String tag) {
        return tag != null
                && TAG_PATTERN.matcher(tag).matches();
    }

    private static String nameKey(String name) {
        return name.toLowerCase(Locale.ROOT);
    }

    /**
     * First-login anti-conflict, store side: returns true when [account] was first
     * established in a Java form other than [identityKind]. The first creation that
     * binds a Java identity for the nickname fixes its form;
     * {@code JAVA_OFFLINE} (pirata), {@code JAVA_PREMIUM} (Mojang) and {@code ELYBY}
     * are different forms, while Mojang and Ely.by are one verified family (the same
     * holder proved through either session server). An account without any bound
     * Java identity has no fixed form yet (legacy/import placeholders) and never
     * conflicts. Bedrock bindings are a separate platform identity and ignored.
     */
    public boolean hasForeignJavaForm(UUID accountUuid, String identityKind) throws SQLException {
        validateKind(identityKind);
        if (accountUuid == null) return false;
        return read(connection -> {
            boolean hasJavaIdentity = exists(connection, """
                    SELECT 1 FROM account_identities
                    WHERE account_uuid = ?
                      AND kind IN ('JAVA_PREMIUM', 'JAVA_OFFLINE', 'ELYBY')
                    """, accountUuid);
            if (!hasJavaIdentity) return false;
            // The same form, or the other member of the verified family, is the
            // holder's own form family — never a conflict.
            String family = isVerifiedKind(identityKind) ? "'JAVA_PREMIUM', 'ELYBY'" : "'JAVA_OFFLINE'";
            return !exists(connection, """
                    SELECT 1 FROM account_identities
                    WHERE account_uuid = ?
                      AND kind IN (%s)
                    """.formatted(family), accountUuid);
        });
    }

    private static boolean isVerifiedKind(String kind) {
        return "JAVA_PREMIUM".equals(kind) || KIND_ELYBY.equals(kind);
    }

    private static void validateKind(String kind) {

        if (!"JAVA_PREMIUM".equals(kind)
                && !"JAVA_OFFLINE".equals(kind)
                && !"BEDROCK".equals(kind)
                && !KIND_ELYBY.equals(kind)) {

            throw new IllegalArgumentException(
                    "Invalid identity kind: " + kind
            );
        }
    }

    private static void validateHash(String hash) {

        if (hash == null
                || hash.isBlank()
                || hash.length() > 256) {

            throw new IllegalArgumentException(
                    "Invalid password hash"
            );
        }
    }

    // =========================================================
    // DATABASE MIGRATIONS
    // =========================================================

    private void migrate() throws SQLException {

        read(connection -> {

            try (Statement statement =
                         connection.createStatement()) {

                statement.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version INTEGER PRIMARY KEY
                    )
                    """);

                try (ResultSet row = statement.executeQuery(
                        "SELECT MAX(version) FROM schema_migrations"
                )) {

                    if (row.next()
                            && row.getInt(1) > SCHEMA_VERSION) {

                        throw new SQLException(
                                "Database schema is newer than "
                                        + "this VoidAuth build supports"
                        );
                    }
                }

                statement.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS accounts (
                        uuid VARCHAR(36) PRIMARY KEY,
                        name VARCHAR(16) NOT NULL UNIQUE,
                        password_hash VARCHAR(256) NOT NULL,
                        created_at BIGINT NOT NULL
                    )
                    """);

                statement.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS recovery_totp (
                        uuid VARCHAR(36) PRIMARY KEY,
                        secret_cipher VARBINARY(512) NOT NULL,
                        last_counter BIGINT NOT NULL
                    )
                    """);

                statement.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS trusted_logins (
                        uuid VARCHAR(36) PRIMARY KEY,
                        ip_tag VARCHAR(64) NOT NULL,
                        credential_tag VARCHAR(64) NOT NULL,
                        expires_at BIGINT NOT NULL
                    )
                    """);

                statement.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS admin_login_totp (
                        uuid VARCHAR(36) PRIMARY KEY,
                        secret_cipher VARBINARY(512) NOT NULL,
                        last_counter BIGINT NOT NULL
                    )
                    """);

                statement.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS account_identities (
                        kind VARCHAR(16) NOT NULL,
                        external_uuid VARCHAR(36) NOT NULL,
                        account_uuid VARCHAR(36) NOT NULL,
                        PRIMARY KEY (kind, external_uuid),
                        UNIQUE (kind, account_uuid)
                    )
                    """);

                statement.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS account_name_keys (
                        name_key VARCHAR(16) PRIMARY KEY,
                        account_uuid VARCHAR(36) NOT NULL UNIQUE
                    )
                    """);

                statement.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS premium_claims (
                        account_uuid VARCHAR(36) PRIMARY KEY,
                        premium_uuid VARCHAR(36) NOT NULL UNIQUE,
                        expires_at BIGINT NOT NULL
                    )
                    """);

                statement.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS elyby_claims (
                        account_uuid VARCHAR(36) PRIMARY KEY,
                        ely_uuid VARCHAR(36) NOT NULL UNIQUE,
                        expires_at BIGINT NOT NULL
                    )
                    """);

                statement.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS auth_switch_claims (
                        account_uuid VARCHAR(36) PRIMARY KEY,
                        kind VARCHAR(16) NOT NULL,
                        external_uuid VARCHAR(36) NOT NULL UNIQUE,
                        expires_at BIGINT NOT NULL
                    )
                    """);

                statement.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS premium_auto_accounts (
                        account_uuid VARCHAR(36) PRIMARY KEY
                    )
                    """);

                statement.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS account_last_ips (
                        account_uuid VARCHAR(36) PRIMARY KEY,
                        ip_tag VARCHAR(64) NOT NULL
                    )
                    """);
            }

            return null;
        });

        transaction(connection -> {

            if (!hasMigration(connection, 4)) {
                execute(connection, """
                    INSERT INTO account_identities (kind, external_uuid, account_uuid)
                    SELECT 'JAVA_PREMIUM', a.uuid, a.uuid
                    FROM accounts a
                    WHERE NOT EXISTS (
                        SELECT 1
                        FROM account_identities i
                        WHERE i.kind = 'JAVA_PREMIUM'
                          AND (i.external_uuid = a.uuid OR i.account_uuid = a.uuid)
                    )
                    """);
            }

            if (!hasMigration(connection, 5)) {

                execute(connection, """
                    INSERT INTO account_name_keys (
                        name_key, account_uuid
                    )
                    SELECT LOWER(a.name), a.uuid
                    FROM accounts a
                    WHERE NOT EXISTS (
                        SELECT 1
                        FROM account_name_keys k
                        WHERE k.account_uuid = a.uuid
                    )
                    """);
            }

            for (int version = 1;
                 version <= SCHEMA_VERSION;
                 version++) {

                if (!hasMigration(connection, version)) {

                    execute(
                            connection,
                            """
                            INSERT INTO schema_migrations (version)
                            VALUES (?)
                            """,
                            version
                    );
                }
            }

            return null;
        });
    }

    private static boolean hasMigration(
            Connection connection,
            int version
    ) throws SQLException {

        return exists(
                connection,
                "SELECT 1 FROM schema_migrations WHERE version = ?",
                version
        );
    }

    // =========================================================
    // ACCOUNT LOOKUP
    // =========================================================

    public Optional<VoidAuthAccount> find(
            UUID uuid
    ) throws SQLException {

        if (uuid == null) {
            return Optional.empty();
        }

        return read(connection -> query(
                connection,
                """
                SELECT name, password_hash, created_at
                FROM accounts
                WHERE uuid = ?
                """,
                row -> new VoidAuthAccount(
                        uuid,
                        row.getString(1),
                        row.getString(2),
                        row.getLong(3)
                ),
                uuid
        ));
    }

    public Optional<VoidAuthAccount> findByName(
            String name
    ) throws SQLException {

        if (!validName(name)) {
            return Optional.empty();
        }

        return read(connection -> query(
                connection,
                """
                SELECT a.uuid, a.name,
                       a.password_hash, a.created_at
                FROM account_name_keys k
                JOIN accounts a ON a.uuid = k.account_uuid
                WHERE k.name_key = ?
                """,
                row -> new VoidAuthAccount(
                        UUID.fromString(row.getString(1)),
                        row.getString(2),
                        row.getString(3),
                        row.getLong(4)
                ),
                nameKey(name)
        ));
    }

    // =========================================================
    // IDENTITIES
    // =========================================================

    public Optional<UUID> resolveIdentity(
            IdentityKind kind,
            UUID externalUuid
    ) throws SQLException {

        return resolveIdentity(
                Objects.requireNonNull(kind).name(),
                externalUuid
        );
    }

    public Optional<UUID> resolveIdentity(
            String kind,
            UUID externalUuid
    ) throws SQLException {

        validateKind(kind);

        if (externalUuid == null) {
            return Optional.empty();
        }

        return read(connection -> query(
                connection,
                """
                SELECT i.account_uuid
                FROM account_identities i
                JOIN accounts a ON a.uuid = i.account_uuid
                WHERE i.kind = ? AND i.external_uuid = ?
                """,
                row -> UUID.fromString(row.getString(1)),
                kind,
                externalUuid
        ));
    }

    public Optional<UUID> findIdentity(
            IdentityKind kind,
            UUID accountUuid
    ) throws SQLException {

        return findIdentity(
                Objects.requireNonNull(kind).name(),
                accountUuid
        );
    }

    public Optional<UUID> findIdentity(
            String kind,
            UUID accountUuid
    ) throws SQLException {

        validateKind(kind);

        if (accountUuid == null) {
            return Optional.empty();
        }

        return read(connection -> query(
                connection,
                """
                SELECT i.external_uuid
                FROM account_identities i
                JOIN accounts a ON a.uuid = i.account_uuid
                WHERE i.kind = ? AND i.account_uuid = ?
                """,
                row -> UUID.fromString(row.getString(1)),
                kind,
                accountUuid
        ));
    }

    public boolean bindVerifiedIdentity(
            UUID accountUuid,
            IdentityKind kind,
            UUID externalUuid
    ) throws SQLException {

        return bindVerifiedIdentity(
                accountUuid,
                Objects.requireNonNull(kind).name(),
                externalUuid
        );
    }

    /**
     * The caller must verify ownership of the external identity
     * before invoking this method.
     */
    public boolean bindVerifiedIdentity(
            UUID accountUuid,
            String kind,
            UUID externalUuid
    ) throws SQLException {

        validateKind(kind);
        Objects.requireNonNull(accountUuid);
        Objects.requireNonNull(externalUuid);

        try {

            return booleanTransaction(connection -> {

                if (!lockAccount(connection, accountUuid)) {
                    return false;
                }

                Optional<UUID> existing = query(
                        connection,
                        """
                        SELECT account_uuid
                        FROM account_identities
                        WHERE kind = ? AND external_uuid = ?
                        """,
                        row -> UUID.fromString(row.getString(1)),
                        kind,
                        externalUuid
                );

                if (existing.isPresent()) {
                    return existing.get().equals(accountUuid);
                }

                // First-login anti-conflict: an authenticated holder may only add the
                // other member of their verified family (Mojang <-> Ely.by). Binding
                // across the pirata/verified divide without the holder-authenticated
                // switch flow is refused: the first form owns the nickname.
                if (isVerifiedKind(kind)) {
                    boolean hasOffline = exists(connection, """
                            SELECT 1 FROM account_identities
                            WHERE account_uuid = ? AND kind = 'JAVA_OFFLINE'
                            """, accountUuid);
                    boolean hasVerified = exists(connection, """
                            SELECT 1 FROM account_identities
                            WHERE account_uuid = ?
                              AND kind IN ('JAVA_PREMIUM', 'ELYBY')
                            """, accountUuid);
                    if (hasOffline && !hasVerified) return false;
                } else if ("JAVA_OFFLINE".equals(kind)) {
                    boolean hasVerified = exists(connection, """
                            SELECT 1 FROM account_identities
                            WHERE account_uuid = ?
                              AND kind IN ('JAVA_PREMIUM', 'ELYBY')
                            """, accountUuid);
                    boolean hasOffline = exists(connection, """
                            SELECT 1 FROM account_identities
                            WHERE account_uuid = ? AND kind = 'JAVA_OFFLINE'
                            """, accountUuid);
                    if (hasVerified && !hasOffline) return false;
                }

                return execute(
                        connection,
                        """
                        INSERT INTO account_identities (
                            kind, external_uuid, account_uuid
                        )
                        VALUES (?, ?, ?)
                        """,
                        kind,
                        externalUuid,
                        accountUuid
                ) == 1;
            });

        } catch (SQLException ex) {

            if (isDuplicate(ex)) {

                return resolveIdentity(kind, externalUuid)
                        .filter(accountUuid::equals)
                        .isPresent();
            }

            throw ex;
        }
    }

    /**
     * Import-only restore: binds an identity exactly as exported, bypassing the
     * first-login anti-conflict guard of {@link #bindVerifiedIdentity}. The caller
     * must already have validated the whole snapshot (account, name keys and every
     * identity) before writing anything; a collision with a live account still
     * fails. Never use for live logins or link commands.
     */
    public boolean bindRestoredIdentity(
            UUID accountUuid,
            IdentityKind kind,
            UUID externalUuid
    ) throws SQLException {
        return bindRestoredIdentity(
                accountUuid,
                Objects.requireNonNull(kind).name(),
                externalUuid
        );
    }

    public boolean bindRestoredIdentity(
            UUID accountUuid,
            String kind,
            UUID externalUuid
    ) throws SQLException {
        validateKind(kind);
        Objects.requireNonNull(accountUuid);
        Objects.requireNonNull(externalUuid);
        try {
            return booleanTransaction(connection -> {
                if (!lockAccount(connection, accountUuid)) {
                    return false;
                }
                Optional<UUID> existing = query(
                        connection,
                        """
                        SELECT account_uuid
                        FROM account_identities
                        WHERE kind = ? AND external_uuid = ?
                        """,
                        row -> UUID.fromString(row.getString(1)),
                        kind,
                        externalUuid
                );
                if (existing.isPresent()) {
                    return existing.get().equals(accountUuid);
                }
                return execute(
                        connection,
                        """
                        INSERT INTO account_identities (
                            kind, external_uuid, account_uuid
                        )
                        VALUES (?, ?, ?)
                        """,
                        kind,
                        externalUuid,
                        accountUuid
                ) == 1;
            });
        } catch (SQLException ex) {
            if (isDuplicate(ex)) {
                return resolveIdentity(kind, externalUuid)
                        .filter(accountUuid::equals)
                        .isPresent();
            }
            throw ex;
        }
    }

    /*
     * Serializes account mutations on databases with row locking.
     * SQLite uses its own transaction-level write locking.
     */
    private static boolean lockAccount(
            Connection connection,
            UUID uuid
    ) throws SQLException {

        String product = connection.getMetaData()
                .getDatabaseProductName()
                .toLowerCase(Locale.ROOT);

        String sql = "SELECT 1 FROM accounts WHERE uuid = ?";

        if (!product.contains("sqlite")) {
            sql += " FOR UPDATE";
        }

        return exists(connection, sql, uuid);
    }

    // =========================================================
    // PREMIUM CLAIMS
    // =========================================================

    public boolean stagePremiumClaim(
            UUID accountUuid,
            UUID premiumUuid,
            String name,
            long expiresAt
    ) throws SQLException {

        if (accountUuid == null
                || premiumUuid == null
                || !validName(name)
                || expiresAt <= 0) {
            return false;
        }

        try {

            return booleanTransaction(connection -> {

                if (!lockAccount(connection, accountUuid)) {
                    return false;
                }

                Optional<String> accountName = query(
                        connection,
                        """
                        SELECT a.name
                        FROM accounts a
                        JOIN account_identities i
                          ON i.account_uuid = a.uuid
                        WHERE a.uuid = ?
                          AND i.kind = 'JAVA_OFFLINE'
                        """,
                        row -> row.getString(1),
                        accountUuid
                );

                if (accountName.isEmpty()
                        || !accountName.get().equalsIgnoreCase(name)) {
                    return false;
                }

                if (exists(
                        connection,
                        """
                        SELECT 1
                        FROM account_identities
                        WHERE kind = 'JAVA_PREMIUM'
                          AND (
                              external_uuid = ?
                              OR account_uuid = ?
                          )
                        """,
                        premiumUuid,
                        accountUuid
                )) {
                    return false;
                }

                execute(
                        connection,
                        """
                        DELETE FROM premium_claims
                        WHERE account_uuid = ?
                        """,
                        accountUuid
                );

                return execute(
                        connection,
                        """
                        INSERT INTO premium_claims (
                            account_uuid, premium_uuid, expires_at
                        )
                        VALUES (?, ?, ?)
                        """,
                        accountUuid,
                        premiumUuid,
                        expiresAt
                ) == 1;
            });

        } catch (SQLException ex) {
            if (isDuplicate(ex)) {
                return false;
            }

            throw ex;
        }
    }

    public boolean completeVerifiedPremiumClaim(
            UUID premiumUuid,
            String verifiedName,
            long now
    ) throws SQLException {

        if (premiumUuid == null || !validName(verifiedName)) {
            return false;
        }

        try {

            return booleanTransaction(connection -> {

                Optional<UUID> claim = query(
                        connection,
                        """
                        SELECT c.account_uuid
                        FROM premium_claims c
                        JOIN accounts a ON a.uuid = c.account_uuid
                        WHERE c.premium_uuid = ?
                          AND c.expires_at > ?
                          AND LOWER(a.name) = ?
                        """,
                        row -> UUID.fromString(row.getString(1)),
                        premiumUuid,
                        now,
                        nameKey(verifiedName)
                );

                if (claim.isEmpty()) {
                    return false;
                }

                UUID accountUuid = claim.get();

                if (!lockAccount(connection, accountUuid)) {
                    return false;
                }

                if (execute(
                        connection,
                        """
                        DELETE FROM premium_claims
                        WHERE account_uuid = ?
                          AND premium_uuid = ?
                          AND expires_at > ?
                          AND EXISTS (
                              SELECT 1 FROM accounts
                              WHERE uuid = ?
                                AND LOWER(name) = ?
                          )
                        """,
                        accountUuid,
                        premiumUuid,
                        now,
                        accountUuid,
                        nameKey(verifiedName)
                ) != 1) {
                    return false;
                }

                execute(
                        connection,
                        """
                        INSERT INTO account_identities (
                            kind, external_uuid, account_uuid
                        )
                        VALUES ('JAVA_PREMIUM', ?, ?)
                        """,
                        premiumUuid,
                        accountUuid
                );

                execute(
                        connection,
                        """
                        INSERT INTO premium_auto_accounts (
                            account_uuid
                        )
                        VALUES (?)
                        """,
                        accountUuid
                );

                clearTrust(connection, accountUuid);

                return true;
            });

        } catch (SQLException ex) {

            if (isDuplicate(ex)) {
                return false;
            }

            throw ex;
        }
    }

    public boolean cancelPremiumClaim(
            UUID accountUuid
    ) throws SQLException {

        return read(connection -> execute(
                connection,
                "DELETE FROM premium_claims WHERE account_uuid = ?",
                accountUuid
        ) > 0);
    }

    public boolean stageElyClaim(
            UUID accountUuid,
            UUID elyUuid,
            String name,
            long expiresAt
    ) throws SQLException {

        if (accountUuid == null
                || elyUuid == null
                || !validName(name)
                || expiresAt <= 0) {
            return false;
        }

        try {

            return booleanTransaction(connection -> {

                if (!lockAccount(connection, accountUuid)) {
                    return false;
                }

                Optional<String> accountName = query(
                        connection,
                        """
                        SELECT a.name
                        FROM accounts a
                        JOIN account_identities i
                          ON i.account_uuid = a.uuid
                        WHERE a.uuid = ?
                          AND i.kind = 'JAVA_OFFLINE'
                        """,
                        row -> row.getString(1),
                        accountUuid
                );

                if (accountName.isEmpty()
                        || !accountName.get().equalsIgnoreCase(name)) {
                    return false;
                }

                if (exists(
                        connection,
                        """
                        SELECT 1
                        FROM account_identities
                        WHERE kind = 'ELYBY'
                          AND (
                              external_uuid = ?
                              OR account_uuid = ?
                          )
                        """,
                        elyUuid,
                        accountUuid
                )) {
                    return false;
                }

                execute(
                        connection,
                        """
                        DELETE FROM elyby_claims
                        WHERE account_uuid = ?
                        """,
                        accountUuid
                );

                return execute(
                        connection,
                        """
                        INSERT INTO elyby_claims (
                            account_uuid, ely_uuid, expires_at
                        )
                        VALUES (?, ?, ?)
                        """,
                        accountUuid,
                        elyUuid,
                        expiresAt
                ) == 1;
            });

        } catch (SQLException ex) {
            if (isDuplicate(ex)) {
                return false;
            }

            throw ex;
        }
    }

    public boolean completeVerifiedElyClaim(
            UUID elyUuid,
            String verifiedName,
            long now
    ) throws SQLException {

        if (elyUuid == null || !validName(verifiedName)) {
            return false;
        }

        try {

            return booleanTransaction(connection -> {

                Optional<UUID> claim = query(
                        connection,
                        """
                        SELECT c.account_uuid
                        FROM elyby_claims c
                        JOIN accounts a ON a.uuid = c.account_uuid
                        WHERE c.ely_uuid = ?
                          AND c.expires_at > ?
                          AND LOWER(a.name) = ?
                        """,
                        row -> UUID.fromString(row.getString(1)),
                        elyUuid,
                        now,
                        nameKey(verifiedName)
                );

                if (claim.isEmpty()) {
                    return false;
                }

                UUID accountUuid = claim.get();

                if (!lockAccount(connection, accountUuid)) {
                    return false;
                }

                if (execute(
                        connection,
                        """
                        DELETE FROM elyby_claims
                        WHERE account_uuid = ?
                          AND ely_uuid = ?
                          AND expires_at > ?
                          AND EXISTS (
                              SELECT 1 FROM accounts
                              WHERE uuid = ?
                                AND LOWER(name) = ?
                          )
                        """,
                        accountUuid,
                        elyUuid,
                        now,
                        accountUuid,
                        nameKey(verifiedName)
                ) != 1) {
                    return false;
                }

                execute(
                        connection,
                        """
                        INSERT INTO account_identities (
                            kind, external_uuid, account_uuid
                        )
                        VALUES ('ELYBY', ?, ?)
                        """,
                        elyUuid,
                        accountUuid
                );

                execute(
                        connection,
                        """
                        INSERT INTO premium_auto_accounts (
                            account_uuid
                        )
                        VALUES (?)
                        """,
                        accountUuid
                );

                clearTrust(connection, accountUuid);

                return true;
            });

        } catch (SQLException ex) {

            if (isDuplicate(ex)) {
                return false;
            }

            throw ex;
        }
    }

    public boolean cancelElyClaim(
            UUID accountUuid
    ) throws SQLException {

        return read(connection -> execute(
                connection,
                "DELETE FROM elyby_claims WHERE account_uuid = ?",
                accountUuid
        ) > 0);
    }

    // =========================================================
    // AUTHENTICATION FORM SWITCH (pirata / Mojang / Ely.by)
    // =========================================================
    //
    // A switch makes exactly one Java identity kind the account's form: the other
    // Java identity rows are removed and, for Mojang/Ely.by, the premium-auto grant
    // follows the new kind. Bedrock bindings are a separate platform identity and
    // are never touched. The caller must have proved ownership of the account
    // (authenticated session) and of the target identity (verified session or a
    // completed staged claim) before invoking these methods.

    /**
     * Stages a verified-form switch: on the first login proved against the target
     * provider within the window, {@link #completeVerifiedAuthSwitch} replaces the
     * account's other Java identities with the proved one.
     */
    public boolean stageAuthSwitchClaim(
            UUID accountUuid,
            String kind,
            UUID externalUuid,
            String name,
            long expiresAt
    ) throws SQLException {
        validateKind(kind);
        if (!"JAVA_PREMIUM".equals(kind) && !KIND_ELYBY.equals(kind)) return false;
        if (accountUuid == null || externalUuid == null || !validName(name) || expiresAt <= 0) return false;
        try {
            return booleanTransaction(connection -> {
                if (!lockAccount(connection, accountUuid)) return false;
                String accountName = query(connection,
                        "SELECT name FROM accounts WHERE uuid = ?",
                        row -> row.getString(1), accountUuid).orElse(null);
                if (accountName == null || !accountName.equalsIgnoreCase(name)) return false;
                Optional<UUID> bound = query(connection, """
                        SELECT account_uuid FROM account_identities
                        WHERE external_uuid = ?
                        """, row -> UUID.fromString(row.getString(1)), externalUuid);
                if (bound.isPresent() && !bound.get().equals(accountUuid)) return false;
                clearFormSwitchClaims(connection, accountUuid);
                return execute(connection, """
                        INSERT INTO auth_switch_claims (account_uuid, kind, external_uuid, expires_at)
                        VALUES (?, ?, ?, ?)
                        """, accountUuid, kind, externalUuid, expiresAt) == 1;
            });
        } catch (SQLException ex) {
            if (isDuplicate(ex)) return false;
            throw ex;
        }
    }

    public boolean cancelAuthSwitchClaim(UUID accountUuid) throws SQLException {
        return read(connection -> execute(connection,
                "DELETE FROM auth_switch_claims WHERE account_uuid = ?", accountUuid) > 0);
    }

    /**
     * Completes a staged switch after the platform proved the target identity in
     * the login handshake. Runs inside {@code VoidAuthPremiumAccountService.resolve}
     * before the identity is resolved, so the proved login lands on the switched
     * account only.
     */
    public boolean completeVerifiedAuthSwitch(
            String kind,
            UUID externalUuid,
            String verifiedName,
            long now
    ) throws SQLException {
        validateKind(kind);
        if (!"JAVA_PREMIUM".equals(kind) && !KIND_ELYBY.equals(kind)) return false;
        if (externalUuid == null || !validName(verifiedName)) return false;
        try {
            return booleanTransaction(connection -> {
                Optional<UUID> claim = query(connection, """
                        SELECT c.account_uuid
                        FROM auth_switch_claims c
                        JOIN accounts a ON a.uuid = c.account_uuid
                        WHERE c.kind = ? AND c.external_uuid = ?
                          AND c.expires_at > ?
                          AND LOWER(a.name) = ?
                        """, row -> UUID.fromString(row.getString(1)),
                        kind, externalUuid, now, nameKey(verifiedName));
                if (claim.isEmpty()) return false;
                UUID accountUuid = claim.get();
                if (!lockAccount(connection, accountUuid)) return false;
                if (execute(connection, """
                        DELETE FROM auth_switch_claims
                        WHERE account_uuid = ? AND kind = ? AND external_uuid = ? AND expires_at > ?
                        """, accountUuid, kind, externalUuid, now) != 1) return false;
                return applyVerifiedIdentitySwitch(connection, accountUuid, kind, externalUuid);
            });
        } catch (SQLException ex) {
            if (isDuplicate(ex)) return false;
            throw ex;
        }
    }

    /**
     * Immediate verified-form switch for a target identity already proved on the
     * live connection. Fails when the external identity belongs to another account.
     */
    public boolean switchToVerifiedIdentity(
            UUID accountUuid,
            IdentityKind kind,
            UUID externalUuid
    ) throws SQLException {
        Objects.requireNonNull(kind);
        if (kind != IdentityKind.JAVA_PREMIUM && kind != IdentityKind.ELYBY) return false;
        if (accountUuid == null || externalUuid == null) return false;
        try {
            return booleanTransaction(connection -> {
                if (!lockAccount(connection, accountUuid)) return false;
                return applyVerifiedIdentitySwitch(connection, accountUuid, kind.name(), externalUuid);
            });
        } catch (SQLException ex) {
            if (isDuplicate(ex)) return false;
            throw ex;
        }
    }

    private boolean applyVerifiedIdentitySwitch(
            Connection connection, UUID accountUuid, String kind, UUID externalUuid
    ) throws SQLException {
        Optional<UUID> bound = query(connection, """
                SELECT account_uuid FROM account_identities
                WHERE kind IN ('JAVA_PREMIUM', 'JAVA_OFFLINE', 'ELYBY') AND external_uuid = ?
                """, row -> UUID.fromString(row.getString(1)), externalUuid);
        if (bound.isPresent() && !bound.get().equals(accountUuid)) return false;
        deleteJavaIdentities(connection, accountUuid);
        if (execute(connection, """
                INSERT INTO account_identities (kind, external_uuid, account_uuid)
                VALUES (?, ?, ?)
                """, kind, externalUuid, accountUuid) != 1) return false;
        if (!exists(connection,
                "SELECT 1 FROM premium_auto_accounts WHERE account_uuid = ?", accountUuid)) {
            execute(connection,
                    "INSERT INTO premium_auto_accounts (account_uuid) VALUES (?)", accountUuid);
        }
        clearFormSwitchClaims(connection, accountUuid);
        clearTrust(connection, accountUuid);
        return true;
    }

    /**
     * Switches the account to the offline (pirata) form. The caller supplies the
     * password hash to store (the verified current one, or a freshly hashed new
     * password for previously passwordless accounts); the premium-auto grant and
     * the Mojang/Ely.by identities are removed.
     */
    public boolean switchToOfflineIdentity(
            UUID accountUuid,
            UUID offlineUuid,
            String passwordHash
    ) throws SQLException {
        validateHash(passwordHash);
        if (accountUuid == null || offlineUuid == null) return false;
        try {
            return booleanTransaction(connection -> {
                if (!lockAccount(connection, accountUuid)) return false;
                String name = query(connection,
                        "SELECT name FROM accounts WHERE uuid = ?",
                        row -> row.getString(1), accountUuid).orElse(null);
                if (name == null || !offlineUuidFor(name).equals(offlineUuid)) return false;
                Optional<UUID> bound = query(connection, """
                        SELECT account_uuid FROM account_identities
                        WHERE kind IN ('JAVA_PREMIUM', 'JAVA_OFFLINE', 'ELYBY') AND external_uuid = ?
                        """, row -> UUID.fromString(row.getString(1)), offlineUuid);
                if (bound.isPresent() && !bound.get().equals(accountUuid)) return false;
                if (execute(connection,
                        "UPDATE accounts SET password_hash = ? WHERE uuid = ?",
                        passwordHash, accountUuid) != 1) return false;
                deleteJavaIdentities(connection, accountUuid);
                execute(connection,
                        "DELETE FROM premium_auto_accounts WHERE account_uuid = ?", accountUuid);
                if (execute(connection, """
                        INSERT INTO account_identities (kind, external_uuid, account_uuid)
                        VALUES ('JAVA_OFFLINE', ?, ?)
                        """, offlineUuid, accountUuid) != 1) return false;
                clearFormSwitchClaims(connection, accountUuid);
                clearTrust(connection, accountUuid);
                return true;
            });
        } catch (SQLException ex) {
            if (isDuplicate(ex)) return false;
            throw ex;
        }
    }

    private static void deleteJavaIdentities(Connection connection, UUID accountUuid)
            throws SQLException {
        execute(connection, """
                DELETE FROM account_identities
                WHERE account_uuid = ? AND kind IN ('JAVA_PREMIUM', 'JAVA_OFFLINE', 'ELYBY')
                """, accountUuid);
    }

    private static void clearFormSwitchClaims(Connection connection, UUID accountUuid)
            throws SQLException {
        execute(connection, "DELETE FROM premium_claims WHERE account_uuid = ?", accountUuid);
        execute(connection, "DELETE FROM elyby_claims WHERE account_uuid = ?", accountUuid);
        execute(connection, "DELETE FROM auth_switch_claims WHERE account_uuid = ?", accountUuid);
    }

    private static UUID offlineUuidFor(String name) {
        return UUID.nameUUIDFromBytes(
                ("OfflinePlayer:" + name).getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    public boolean enablePremiumAuto(
            UUID accountUuid,
            UUID premiumUuid
    ) throws SQLException {

        if (accountUuid == null || premiumUuid == null) {
            return false;
        }

        try {

            return booleanTransaction(connection -> {

                if (!lockAccount(connection, accountUuid)) {
                    return false;
                }

                if (!exists(
                        connection,
                        """
                        SELECT 1 FROM account_identities
                        WHERE kind IN ('JAVA_PREMIUM', ?)
                          AND account_uuid = ?
                          AND external_uuid = ?
                        """,
                        KIND_ELYBY,
                        accountUuid,
                        premiumUuid
                )) {
                    return false;
                }

                if (exists(
                        connection,
                        """
                        SELECT 1 FROM premium_auto_accounts
                        WHERE account_uuid = ?
                        """,
                        accountUuid
                )) {
                    return true;
                }

                return execute(
                        connection,
                        """
                        INSERT INTO premium_auto_accounts (
                            account_uuid
                        )
                        VALUES (?)
                        """,
                        accountUuid
                ) == 1;
            });

        } catch (SQLException ex) {

            if (isDuplicate(ex)) {

                return premiumAutoEnabled(accountUuid)
                        && (findIdentity(
                                        IdentityKind.JAVA_PREMIUM,
                                        accountUuid
                                ).filter(premiumUuid::equals).isPresent()
                                || findIdentity(
                                        KIND_ELYBY,
                                        accountUuid
                                ).filter(premiumUuid::equals).isPresent());
            }

            throw ex;
        }
    }

    public boolean premiumAutoEnabled(
            UUID accountUuid
    ) throws SQLException {

        if (accountUuid == null) {
            return false;
        }

        return read(connection -> exists(
                connection,
                """
                SELECT 1
                FROM premium_auto_accounts p
                JOIN accounts a ON a.uuid = p.account_uuid
                JOIN account_identities i
                  ON i.account_uuid = p.account_uuid
                WHERE p.account_uuid = ?
                  AND i.kind IN ('JAVA_PREMIUM', ?)
                """,
                accountUuid,
                KIND_ELYBY
        ));
    }

    public boolean isPremiumOrOriginal(
            UUID accountUuid
    ) throws SQLException {

        if (accountUuid == null) {
            return false;
        }

        return read(connection -> exists(
                connection,
                """
                SELECT 1
                FROM account_identities i
                JOIN accounts a ON a.uuid = i.account_uuid
                WHERE i.account_uuid = ?
                  AND i.kind IN ('JAVA_PREMIUM', ?)
                """,
                accountUuid,
                KIND_ELYBY
        ));
    }

    // =========================================================
    // ACCOUNT CREATION
    // =========================================================

    public boolean insert(
            VoidAuthAccount account
    ) throws SQLException {

        return insert(account, (String) null, null);
    }

    public boolean insert(
            VoidAuthAccount account,
            IdentityKind identityKind,
            UUID externalUuid
    ) throws SQLException {

        return insert(
                account,
                identityKind == null
                        ? null
                        : identityKind.name(),
                externalUuid
        );
    }

    public boolean insert(
            VoidAuthAccount account,
            String identityKind,
            UUID externalUuid
    ) throws SQLException {

        Objects.requireNonNull(account, "account");
        Objects.requireNonNull(account.uuid(), "account.uuid");

        if (!validName(account.name())) {
            throw new IllegalArgumentException(
                    "Invalid account name"
            );
        }

        validateHash(account.passwordHash());

        if ((identityKind == null) != (externalUuid == null)) {

            throw new IllegalArgumentException(
                    "Identity kind and UUID must be provided together"
            );
        }

        if (identityKind != null) {
            validateKind(identityKind);
        }

        try {

            return booleanTransaction(connection -> {

                execute(
                        connection,
                        """
                        INSERT INTO accounts (
                            uuid, name, password_hash, created_at
                        )
                        VALUES (?, ?, ?, ?)
                        """,
                        account.uuid(),
                        account.name(),
                        account.passwordHash(),
                        account.createdAt()
                );

                execute(
                        connection,
                        """
                        INSERT INTO account_name_keys (
                            name_key, account_uuid
                        )
                        VALUES (?, ?)
                        """,
                        nameKey(account.name()),
                        account.uuid()
                );

                if (identityKind != null) {

                    execute(
                            connection,
                            """
                            INSERT INTO account_identities (
                                kind, external_uuid, account_uuid
                            )
                            VALUES (?, ?, ?)
                            """,
                            identityKind,
                            externalUuid,
                            account.uuid()
                    );
                }

                return true;
            });

        } catch (SQLException ex) {

            if (isDuplicate(ex)) {
                return false;
            }

            throw ex;
        }
    }

    /** One verified external identity bound to an account during a bulk import. */
    public record IdentityBinding(String kind, UUID externalUuid) {

        public IdentityBinding {

            Objects.requireNonNull(kind, "kind");
            Objects.requireNonNull(externalUuid, "externalUuid");
            validateKind(kind);
        }
    }

    /** One account plus its identity bindings, applied together by {@link #insertAll(List)}. */
    public record BulkAccount(VoidAuthAccount account, List<IdentityBinding> identities) {

        public BulkAccount {

            Objects.requireNonNull(account, "account");
            identities = identities == null ? List.of() : List.copyOf(identities);
        }
    }

    /**
     * Inserts many accounts inside a single database transaction, so an import either commits
     * completely or leaves the store untouched (unlike per-row compensating rollback).
     *
     * <p>Every account is validated exactly like {@link #insert(VoidAuthAccount, String, UUID)}.
     * An account, name key or identity that already exists is skipped (never overwritten) and
     * does not fail the transaction; any other error rolls the whole batch back.</p>
     *
     * @return the number of accounts actually inserted
     */
    public int insertAll(List<BulkAccount> accounts) throws SQLException {

        Objects.requireNonNull(accounts, "accounts");

        for (BulkAccount bulk : accounts) {

            if (!validName(bulk.account().name())) {
                throw new IllegalArgumentException("Invalid account name");
            }

            validateHash(bulk.account().passwordHash());
        }

        return transaction(connection -> {

            int inserted = 0;

            for (BulkAccount bulk : accounts) {

                VoidAuthAccount account = bulk.account();

                try {
                    execute(
                            connection,
                            """
                            INSERT INTO accounts (
                                uuid, name, password_hash, created_at
                            )
                            VALUES (?, ?, ?, ?)
                            """,
                            account.uuid(),
                            account.name(),
                            account.passwordHash(),
                            account.createdAt()
                    );
                } catch (SQLException ex) {

                    if (isDuplicate(ex)) {
                        continue;
                    }

                    throw ex;
                }

                try {
                    execute(
                            connection,
                            """
                            INSERT INTO account_name_keys (
                                name_key, account_uuid
                            )
                            VALUES (?, ?)
                            """,
                            nameKey(account.name()),
                            account.uuid()
                    );
                } catch (SQLException ex) {

                    if (isDuplicate(ex)) {
                        continue;
                    }

                    throw ex;
                }

                for (IdentityBinding binding : bulk.identities()) {

                    try {
                        execute(
                                connection,
                                """
                                INSERT INTO account_identities (
                                    kind, external_uuid, account_uuid
                                )
                                VALUES (?, ?, ?)
                                """,
                                binding.kind(),
                                binding.externalUuid(),
                                account.uuid()
                        );
                    } catch (SQLException ex) {

                        if (isDuplicate(ex)) {
                            continue;
                        }

                        throw ex;
                    }
                }

                inserted++;
            }

            return inserted;
        });
    }

    // =========================================================
    // PASSWORD MANAGEMENT
    // =========================================================

    public boolean updateHash(
            UUID uuid,
            String expectedHash,
            String newHash
    ) throws SQLException {

        Objects.requireNonNull(uuid);
        validateHash(expectedHash);
        validateHash(newHash);

        return booleanTransaction(connection -> {

            if (!lockAccount(connection, uuid)) {
                return false;
            }

            if (execute(
                    connection,
                    """
                    UPDATE accounts
                    SET password_hash = ?
                    WHERE uuid = ?
                      AND password_hash = ?
                    """,
                    newHash,
                    uuid,
                    expectedHash
            ) != 1) {
                return false;
            }

            clearTrust(connection, uuid);

            execute(
                    connection,
                    "DELETE FROM premium_claims WHERE account_uuid = ?",
                    uuid
            );

            return true;
        });
    }

    public boolean resetRegistration(
            UUID uuid
    ) throws SQLException {

        Objects.requireNonNull(uuid);

        return booleanTransaction(connection -> {

            if (!lockAccount(connection, uuid)) {
                return false;
            }

            execute(
                    connection,
                    """
                    UPDATE accounts
                    SET password_hash = ?
                    WHERE uuid = ?
                    """,
                    UNREGISTERED_HASH,
                    uuid
            );

            clearTrust(connection, uuid);

            execute(
                    connection,
                    "DELETE FROM account_last_ips WHERE account_uuid = ?",
                    uuid
            );

            execute(
                    connection,
                    "DELETE FROM recovery_totp WHERE uuid = ?",
                    uuid
            );

            execute(
                    connection,
                    "DELETE FROM premium_claims WHERE account_uuid = ?",
                    uuid
            );

            return true;
        });
    }

    // =========================================================
    // ACCOUNT RENAME
    // =========================================================

    public RenameResult rename(
            UUID accountUuid,
            String newName
    ) throws SQLException {

        if (accountUuid == null || !validName(newName)) {

            throw new IllegalArgumentException(
                    "Invalid account rename"
            );
        }

        try {

            return transaction(connection -> {

                if (!lockAccount(connection, accountUuid)) {
                    return RenameResult.NOT_FOUND;
                }

                Optional<String> current = query(
                        connection,
                        "SELECT name FROM accounts WHERE uuid = ?",
                        row -> row.getString(1),
                        accountUuid
                );

                if (current.isEmpty()) {
                    return RenameResult.NOT_FOUND;
                }

                if (current.get().equals(newName)) {
                    return RenameResult.UNCHANGED;
                }

                String newKey = nameKey(newName);

                Optional<UUID> owner = query(
                        connection,
                        """
                        SELECT account_uuid
                        FROM account_name_keys
                        WHERE name_key = ?
                        """,
                        row -> UUID.fromString(row.getString(1)),
                        newKey
                );

                if (owner.isPresent()
                        && !owner.get().equals(accountUuid)) {
                    return RenameResult.NAME_TAKEN;
                }

                execute(
                        connection,
                        "UPDATE accounts SET name = ? WHERE uuid = ?",
                        newName,
                        accountUuid
                );

                execute(
                        connection,
                        """
                        DELETE FROM account_name_keys
                        WHERE account_uuid = ?
                        """,
                        accountUuid
                );

                execute(
                        connection,
                        """
                        INSERT INTO account_name_keys (
                            name_key, account_uuid
                        )
                        VALUES (?, ?)
                        """,
                        newKey,
                        accountUuid
                );

                return RenameResult.RENAMED;
            });

        } catch (SQLException ex) {

            if (isDuplicate(ex)) {
                return RenameResult.NAME_TAKEN;
            }

            throw ex;
        }
    }

    // =========================================================
    // TRUSTED LOGINS
    // =========================================================

    public Optional<TrustRecord> trust(
            UUID uuid
    ) throws SQLException {

        if (uuid == null) {
            return Optional.empty();
        }

        return read(connection -> query(
                connection,
                """
                SELECT ip_tag, credential_tag, expires_at
                FROM trusted_logins
                WHERE uuid = ?
                """,
                row -> new TrustRecord(
                        row.getString(1),
                        row.getString(2),
                        row.getLong(3)
                ),
                uuid
        ));
    }

    public void revokeTrust(
            UUID uuid
    ) throws SQLException {

        read(connection -> {
            clearTrust(connection, uuid);
            return null;
        });
    }

    public boolean rememberTrust(
            UUID uuid,
            String ipTag,
            String credentialTag,
            long expiresAt
    ) throws SQLException {

        if (uuid == null
                || !validTag(ipTag)
                || !validTag(credentialTag)
                || expiresAt <= 0) {

            throw new IllegalArgumentException(
                    "Invalid trusted login"
            );
        }

        return booleanTransaction(connection -> {

            if (!lockAccount(connection, uuid)) {
                return false;
            }

            clearTrust(connection, uuid);

            return execute(
                    connection,
                    """
                    INSERT INTO trusted_logins (
                        uuid, ip_tag, credential_tag, expires_at
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    uuid,
                    ipTag,
                    credentialTag,
                    expiresAt
            ) == 1;
        });
    }

    private static void clearTrust(
            Connection connection,
            UUID uuid
    ) throws SQLException {

        execute(
                connection,
                "DELETE FROM trusted_logins WHERE uuid = ?",
                uuid
        );
    }

    // =========================================================
    // LOGIN ADDRESS TAGS
    // =========================================================

    public boolean rememberLastIp(
            UUID uuid,
            String ipTag
    ) throws SQLException {

        if (uuid == null || !validTag(ipTag)) {

            throw new IllegalArgumentException(
                    "Invalid login address tag"
            );
        }

        return booleanTransaction(connection -> {

            if (!lockAccount(connection, uuid)) {
                return false;
            }

            execute(
                    connection,
                    """
                    DELETE FROM account_last_ips
                    WHERE account_uuid = ?
                    """,
                    uuid
            );

            return execute(
                    connection,
                    """
                    INSERT INTO account_last_ips (
                        account_uuid, ip_tag
                    )
                    VALUES (?, ?)
                    """,
                    uuid,
                    ipTag
            ) == 1;
        });
    }

    public List<String> namesByLastIpTag(
            String ipTag
    ) throws SQLException {

        if (!validTag(ipTag)) {

            throw new IllegalArgumentException(
                    "Invalid login address tag"
            );
        }

        return read(connection -> {

            List<String> names = new ArrayList<>();

            try (PreparedStatement statement = prepare(
                    connection,
                    """
                    SELECT a.name
                    FROM accounts a
                    JOIN account_last_ips l
                      ON a.uuid = l.account_uuid
                    WHERE l.ip_tag = ?
                    ORDER BY a.name
                    LIMIT 100
                    """,
                    ipTag
            );
                 ResultSet rows = statement.executeQuery()) {

                while (rows.next()) {
                    names.add(rows.getString(1));
                }
            }

            return List.copyOf(names);
        });
    }

    // =========================================================
    // TOTP RECOVERY
    // =========================================================

    public Optional<RecoveryRecord> recovery(
            UUID uuid
    ) throws SQLException {

        if (uuid == null) {
            return Optional.empty();
        }

        return read(connection -> query(
                connection,
                """
                SELECT secret_cipher, last_counter
                FROM recovery_totp
                WHERE uuid = ?
                """,
                row -> new RecoveryRecord(
                        row.getBytes(1),
                        row.getLong(2)
                ),
                uuid
        ));
    }

    public boolean saveRecovery(
            UUID uuid,
            byte[] secretCipher,
            long confirmedCounter
    ) throws SQLException {

        if (uuid == null
                || secretCipher == null
                || secretCipher.length != 48
                || confirmedCounter < 0) {

            throw new IllegalArgumentException(
                    "Invalid recovery enrollment"
            );
        }

        byte[] cipher = secretCipher.clone();

        return booleanTransaction(connection -> {

            if (!lockAccount(connection, uuid)) {
                return false;
            }

            execute(
                    connection,
                    "DELETE FROM recovery_totp WHERE uuid = ?",
                    uuid
            );

            if (execute(
                    connection,
                    """
                    INSERT INTO recovery_totp (
                        uuid, secret_cipher, last_counter
                    )
                    VALUES (?, ?, ?)
                    """,
                    uuid,
                    cipher,
                    confirmedCounter
            ) != 1) {
                return false;
            }

            clearTrust(connection, uuid);

            return true;
        });
    }

    public boolean recoverPassword(
            UUID uuid,
            long previousCounter,
            long matchedCounter,
            String expectedHash,
            String newHash
    ) throws SQLException {

        if (uuid == null
                || previousCounter < 0
                || matchedCounter <= previousCounter) {
            return false;
        }

        validateHash(expectedHash);
        validateHash(newHash);

        return booleanTransaction(connection -> {

            if (!lockAccount(connection, uuid)) {
                return false;
            }

            if (execute(
                    connection,
                    """
                    UPDATE recovery_totp
                    SET last_counter = ?
                    WHERE uuid = ?
                      AND last_counter = ?
                    """,
                    matchedCounter,
                    uuid,
                    previousCounter
            ) != 1) {
                return false;
            }

            if (execute(
                    connection,
                    """
                    UPDATE accounts
                    SET password_hash = ?
                    WHERE uuid = ?
                      AND password_hash = ?
                    """,
                    newHash,
                    uuid,
                    expectedHash
            ) != 1) {
                return false;
            }

            clearTrust(connection, uuid);

            execute(
                    connection,
                    "DELETE FROM premium_claims WHERE account_uuid = ?",
                    uuid
            );

            return true;
        });
    }

    Optional<RecoveryRecord> adminTotp(UUID uuid) throws SQLException {
        return read(connection -> query(connection, """
                SELECT secret_cipher, last_counter FROM admin_login_totp WHERE uuid = ?
                """, row -> new RecoveryRecord(row.getBytes(1), row.getLong(2)), uuid));
    }

    boolean enrollAdminTotp(UUID uuid, byte[] cipher, long counter) throws SQLException {
        return booleanTransaction(connection -> {
            if (!lockAccount(connection, uuid) || exists(connection,
                    "SELECT 1 FROM admin_login_totp WHERE uuid = ?", uuid)) return false;
            return execute(connection, """
                    INSERT INTO admin_login_totp (uuid, secret_cipher, last_counter) VALUES (?, ?, ?)
                    """, uuid, cipher, counter) == 1;
        });
    }

    boolean consumeAdminTotp(UUID uuid, RecoveryRecord enrollment, long counter) throws SQLException {
        if (counter <= enrollment.lastCounter()) return false;
        return booleanTransaction(connection -> execute(connection, """
                UPDATE admin_login_totp SET last_counter = ?
                WHERE uuid = ? AND secret_cipher = ? AND last_counter = ?
                """, counter, uuid, enrollment.secretCipher(), enrollment.lastCounter()) == 1);
    }

    // =========================================================
    // ACCOUNT DELETION
    // =========================================================

    public boolean delete(
            UUID uuid,
            String expectedHash
    ) throws SQLException {

        Objects.requireNonNull(uuid);
        validateHash(expectedHash);

        return booleanTransaction(connection -> {

            if (!lockAccount(connection, uuid)) {
                return false;
            }

            if (!exists(
                    connection,
                    """
                    SELECT 1 FROM accounts
                    WHERE uuid = ? AND password_hash = ?
                    """,
                    uuid,
                    expectedHash
            )) {
                return false;
            }

            execute(
                    connection,
                    "DELETE FROM recovery_totp WHERE uuid = ?",
                    uuid
            );
            execute(connection, "DELETE FROM admin_login_totp WHERE uuid = ?", uuid);

            clearTrust(connection, uuid);

            execute(
                    connection,
                    "DELETE FROM account_last_ips WHERE account_uuid = ?",
                    uuid
            );

            execute(
                    connection,
                    "DELETE FROM premium_claims WHERE account_uuid = ?",
                    uuid
            );

            execute(
                    connection,
                    """
                    DELETE FROM premium_auto_accounts
                    WHERE account_uuid = ?
                    """,
                    uuid
            );

            execute(
                    connection,
                    """
                    DELETE FROM account_identities
                    WHERE account_uuid = ?
                    """,
                    uuid
            );

            execute(
                    connection,
                    """
                    DELETE FROM account_name_keys
                    WHERE account_uuid = ?
                    """,
                    uuid
            );

            return execute(
                    connection,
                    """
                    DELETE FROM accounts
                    WHERE uuid = ?
                      AND password_hash = ?
                    """,
                    uuid,
                    expectedHash
            ) == 1;
        });
    }

    // =========================================================
    // ACCOUNT PAGINATION
    // =========================================================

    public List<VoidAuthAccountInfo> list(
            int offset,
            int limit
    ) throws SQLException {

        if (offset < 0 || limit < 1 || limit > 100) {

            throw new IllegalArgumentException(
                    "Invalid account page"
            );
        }

        return read(connection -> {

            List<VoidAuthAccountInfo> accounts =
                    new ArrayList<>();

            try (PreparedStatement statement = prepare(
                    connection,
                    """
                    SELECT uuid, name, created_at
                    FROM accounts
                    ORDER BY uuid
                    LIMIT ? OFFSET ?
                    """,
                    limit,
                    offset
            );
                 ResultSet rows = statement.executeQuery()) {

                while (rows.next()) {

                    accounts.add(new VoidAuthAccountInfo(
                            UUID.fromString(rows.getString(1)),
                            rows.getString(2),
                            rows.getLong(3)
                    ));
                }
            }

            return List.copyOf(accounts);
        });
    }

    // =========================================================
    // CONNECTION POOL
    // =========================================================

    public DataSource dataSource() {
        return pool;
    }

    public VoidAuthPoolStatus status() {

        if (pool.isClosed()) {
            return new VoidAuthPoolStatus(true, 0, 0, 0);
        }

        var bean = pool.getHikariPoolMXBean();

        if (bean == null) {
            return new VoidAuthPoolStatus(false, 0, 0, 0);
        }

        return new VoidAuthPoolStatus(
                false,
                bean.getActiveConnections(),
                bean.getIdleConnections(),
                bean.getThreadsAwaitingConnection()
        );
    }

    @Override
    public void close() {

        if (!pool.isClosed()) {
            pool.close();
        }
    }
}
