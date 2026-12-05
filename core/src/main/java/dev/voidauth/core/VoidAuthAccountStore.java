package dev.voidauth.core;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Optional;
import java.util.UUID;

/** Owns the account schema and closes its connection pool with the plugin. */
public final class VoidAuthAccountStore implements AutoCloseable {
    public static final String UNREGISTERED_HASH = "!unregistered";
    private final HikariDataSource pool;

    public static VoidAuthAccountStore sqlite(Path database, int poolSize) throws Exception {
        Path absolute = database.toAbsolutePath().normalize();
        Files.createDirectories(absolute.getParent());
        return new VoidAuthAccountStore("jdbc:sqlite:" + absolute, null, null, poolSize);
    }

    public VoidAuthAccountStore(String jdbcUrl, String username, String password, int poolSize) throws SQLException {
        if (jdbcUrl == null || jdbcUrl.isBlank() || poolSize < 1 || poolSize > 32) {
            throw new IllegalArgumentException("Invalid database configuration");
        }
        HikariConfig config = new HikariConfig();
        config.setJdbcUrl(jdbcUrl);
        if (username != null) config.setUsername(username);
        if (password != null) config.setPassword(password);
        config.setMaximumPoolSize(jdbcUrl.startsWith("jdbc:sqlite:") ? 1 : poolSize);
        config.setPoolName("VoidAuth-accounts");
        config.setConnectionTimeout(10000);
        pool = new HikariDataSource(config);
        try {
            migrate();
        } catch (SQLException ex) {
            pool.close();
            throw ex;
        }
    }

    private void migrate() throws SQLException {
        try (Connection connection = pool.getConnection(); Statement statement = connection.createStatement()) {
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY)");
            try (ResultSet versions = statement.executeQuery("SELECT MAX(version) FROM schema_migrations")) {
                if (versions.next() && versions.getInt(1) > 8)
                    throw new SQLException("Database schema is newer than this VoidAuth build supports");
            }
            connection.setAutoCommit(false);
            try {
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS accounts (uuid VARCHAR(36) PRIMARY KEY, name VARCHAR(16) NOT NULL UNIQUE, password_hash VARCHAR(256) NOT NULL, created_at BIGINT NOT NULL)");
                if (!hasMigration(statement, 1)) statement.executeUpdate("INSERT INTO schema_migrations (version) VALUES (1)");
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS recovery_totp (uuid VARCHAR(36) PRIMARY KEY, secret_cipher VARBINARY(512) NOT NULL, last_counter BIGINT NOT NULL)");
                if (!hasMigration(statement, 2)) statement.executeUpdate("INSERT INTO schema_migrations (version) VALUES (2)");
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS trusted_logins (uuid VARCHAR(36) PRIMARY KEY, ip_tag VARCHAR(64) NOT NULL, credential_tag VARCHAR(64) NOT NULL, expires_at BIGINT NOT NULL)");
                if (!hasMigration(statement, 3)) statement.executeUpdate("INSERT INTO schema_migrations (version) VALUES (3)");
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS account_identities (kind VARCHAR(16) NOT NULL, external_uuid VARCHAR(36) NOT NULL, account_uuid VARCHAR(36) NOT NULL, PRIMARY KEY (kind, external_uuid), UNIQUE (kind, account_uuid))");
                if (!hasMigration(statement, 4)) {
                    statement.executeUpdate("INSERT INTO account_identities (kind, external_uuid, account_uuid) "
                            + "SELECT 'JAVA_PREMIUM', a.uuid, a.uuid FROM accounts a "
                            + "WHERE NOT EXISTS (SELECT 1 FROM account_identities i "
                            + "WHERE i.kind = 'JAVA_PREMIUM' AND i.external_uuid = a.uuid)");
                    statement.executeUpdate("INSERT INTO schema_migrations (version) VALUES (4)");
                }
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS account_name_keys (name_key VARCHAR(16) PRIMARY KEY, account_uuid VARCHAR(36) NOT NULL UNIQUE)");
                if (!hasMigration(statement, 5)) {
                    statement.executeUpdate("INSERT INTO account_name_keys (name_key, account_uuid) "
                            + "SELECT LOWER(a.name), a.uuid FROM accounts a "
                            + "WHERE NOT EXISTS (SELECT 1 FROM account_name_keys k WHERE k.account_uuid = a.uuid)");
                    statement.executeUpdate("INSERT INTO schema_migrations (version) VALUES (5)");
                }
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS premium_claims (account_uuid VARCHAR(36) PRIMARY KEY, premium_uuid VARCHAR(36) NOT NULL UNIQUE, expires_at BIGINT NOT NULL)");
                if (!hasMigration(statement, 6)) statement.executeUpdate("INSERT INTO schema_migrations (version) VALUES (6)");
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS premium_auto_accounts (account_uuid VARCHAR(36) PRIMARY KEY)");
                if (!hasMigration(statement, 7)) statement.executeUpdate("INSERT INTO schema_migrations (version) VALUES (7)");
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS account_last_ips (account_uuid VARCHAR(36) PRIMARY KEY, ip_tag VARCHAR(64) NOT NULL)");
                if (!hasMigration(statement, 8)) statement.executeUpdate("INSERT INTO schema_migrations (version) VALUES (8)");
                connection.commit();
            } catch (SQLException ex) {
                connection.rollback();
                throw ex;
            }
        }
    }

    private static boolean hasMigration(Statement statement, int version) throws SQLException {
        try (ResultSet row = statement.executeQuery("SELECT version FROM schema_migrations WHERE version = " + version)) {
            return row.next();
        }
    }

    public Optional<VoidAuthAccount> find(UUID uuid) throws SQLException {
        try (Connection connection = pool.getConnection();
                PreparedStatement query = connection.prepareStatement("SELECT name, password_hash, created_at FROM accounts WHERE uuid = ?")) {
            query.setString(1, uuid.toString());
            try (ResultSet row = query.executeQuery()) {
                return row.next() ? Optional.of(new VoidAuthAccount(uuid, row.getString(1), row.getString(2), row.getLong(3))) : Optional.empty();
            }
        }
    }

    public Optional<VoidAuthAccount> findByName(String name) throws SQLException {
        if (name == null || !name.matches("[A-Za-z0-9_]{3,16}")) return Optional.empty();
        try (Connection connection = pool.getConnection();
                PreparedStatement query = connection.prepareStatement(
                        "SELECT a.uuid, a.name, a.password_hash, a.created_at FROM account_name_keys k "
                        + "JOIN accounts a ON a.uuid = k.account_uuid WHERE k.name_key = ?")) {
            query.setString(1, name.toLowerCase(java.util.Locale.ROOT));
            try (ResultSet row = query.executeQuery()) {
                return row.next() ? Optional.of(new VoidAuthAccount(UUID.fromString(row.getString(1)),
                        row.getString(2), row.getString(3), row.getLong(4))) : Optional.empty();
            }
        }
    }

    public enum IdentityKind { JAVA_PREMIUM, JAVA_OFFLINE, BEDROCK }

    public Optional<UUID> resolveIdentity(IdentityKind kind, UUID externalUuid) throws SQLException {
        try (Connection connection = pool.getConnection();
                PreparedStatement query = connection.prepareStatement(
                        "SELECT account_uuid FROM account_identities WHERE kind = ? AND external_uuid = ?")) {
            query.setString(1, kind.name());
            query.setString(2, externalUuid.toString());
            try (ResultSet row = query.executeQuery()) {
                return row.next() ? Optional.of(UUID.fromString(row.getString(1))) : Optional.empty();
            }
        }
    }

    /** Finds the external UUID bound to an account for the given identity kind, when present. */
    public Optional<UUID> findIdentity(IdentityKind kind, UUID accountUuid) throws SQLException {
        try (Connection connection = pool.getConnection();
                PreparedStatement query = connection.prepareStatement(
                        "SELECT external_uuid FROM account_identities WHERE kind = ? AND account_uuid = ?")) {
            query.setString(1, kind.name());
            query.setString(2, accountUuid.toString());
            try (ResultSet row = query.executeQuery()) {
                return row.next() ? Optional.of(UUID.fromString(row.getString(1))) : Optional.empty();
            }
        }
    }

    /** Bind only after the adapter has verified the external identity or authenticated its offline account. */
    public boolean bindVerifiedIdentity(UUID accountUuid, IdentityKind kind, UUID externalUuid) throws SQLException {
        try (Connection connection = pool.getConnection()) {
            try (PreparedStatement query = connection.prepareStatement(
                    "SELECT account_uuid FROM account_identities WHERE kind = ? AND external_uuid = ?")) {
                query.setString(1, kind.name());
                query.setString(2, externalUuid.toString());
                try (ResultSet row = query.executeQuery()) {
                    if (row.next()) return accountUuid.toString().equals(row.getString(1));
                }
            }
            try (PreparedStatement insert = connection.prepareStatement(
                    "INSERT INTO account_identities (kind, external_uuid, account_uuid) SELECT ?, ?, uuid FROM accounts WHERE uuid = ?")) {
                insert.setString(1, kind.name());
                insert.setString(2, externalUuid.toString());
                insert.setString(3, accountUuid.toString());
                try {
                    return insert.executeUpdate() == 1;
                } catch (SQLException ex) {
                    if ((ex.getSQLState() != null && ex.getSQLState().startsWith("23")) || ex.getErrorCode() == 19)
                        return false;
                    throw ex;
                }
            }
        }
    }

    /** Stage an authenticated offline account's upgrade; this does not grant premium identity. */
    public boolean stagePremiumClaim(UUID accountUuid, UUID premiumUuid, String name, long expiresAt) throws SQLException {
        if (accountUuid == null || premiumUuid == null || name == null || expiresAt <= 0) return false;
        try (Connection connection = pool.getConnection()) {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement account = connection.prepareStatement(
                        "SELECT a.name FROM accounts a JOIN account_identities i ON i.account_uuid = a.uuid "
                        + "WHERE a.uuid = ? AND i.kind = 'JAVA_OFFLINE'")) {
                    account.setString(1, accountUuid.toString());
                    try (ResultSet row = account.executeQuery()) {
                        if (!row.next() || !row.getString(1).equalsIgnoreCase(name)) {
                            connection.rollback();
                            return false;
                        }
                    }
                }
                try (PreparedStatement linked = connection.prepareStatement(
                        "SELECT account_uuid FROM account_identities WHERE kind = 'JAVA_PREMIUM' "
                        + "AND (external_uuid = ? OR account_uuid = ?)")) {
                    linked.setString(1, premiumUuid.toString());
                    linked.setString(2, accountUuid.toString());
                    try (ResultSet row = linked.executeQuery()) {
                        if (row.next()) { connection.rollback(); return false; }
                    }
                }
                try (PreparedStatement clear = connection.prepareStatement(
                        "DELETE FROM premium_claims WHERE account_uuid = ?")) {
                    clear.setString(1, accountUuid.toString());
                    clear.executeUpdate();
                }
                try (PreparedStatement insert = connection.prepareStatement(
                        "INSERT INTO premium_claims (account_uuid, premium_uuid, expires_at) VALUES (?, ?, ?)")) {
                    insert.setString(1, accountUuid.toString());
                    insert.setString(2, premiumUuid.toString());
                    insert.setLong(3, expiresAt);
                    insert.executeUpdate();
                }
                connection.commit();
                return true;
            } catch (SQLException ex) {
                connection.rollback();
                if ((ex.getSQLState() != null && ex.getSQLState().startsWith("23")) || ex.getErrorCode() == 19) return false;
                throw ex;
            }
        }
    }

    /** Call only after the platform has verified this premium UUID through the official login protocol. */
    public boolean completeVerifiedPremiumClaim(UUID premiumUuid, String verifiedName, long now) throws SQLException {
        if (premiumUuid == null || verifiedName == null) return false;
        try (Connection connection = pool.getConnection()) {
            connection.setAutoCommit(false);
            try {
                String accountUuid;
                try (PreparedStatement claim = connection.prepareStatement(
                        "SELECT c.account_uuid, a.name, c.expires_at FROM premium_claims c "
                        + "JOIN accounts a ON a.uuid = c.account_uuid WHERE c.premium_uuid = ?")) {
                    claim.setString(1, premiumUuid.toString());
                    try (ResultSet row = claim.executeQuery()) {
                        if (!row.next() || row.getLong(3) <= now || !row.getString(2).equalsIgnoreCase(verifiedName)) {
                            connection.rollback();
                            return false;
                        }
                        accountUuid = row.getString(1);
                    }
                }
                try (PreparedStatement bind = connection.prepareStatement(
                        "INSERT INTO account_identities (kind, external_uuid, account_uuid) VALUES ('JAVA_PREMIUM', ?, ?)")) {
                    bind.setString(1, premiumUuid.toString());
                    bind.setString(2, accountUuid);
                    bind.executeUpdate();
                }
                try (PreparedStatement clear = connection.prepareStatement(
                        "DELETE FROM premium_claims WHERE account_uuid = ? AND premium_uuid = ?")) {
                    clear.setString(1, accountUuid);
                    clear.setString(2, premiumUuid.toString());
                    if (clear.executeUpdate() != 1) { connection.rollback(); return false; }
                }
                try (PreparedStatement grant = connection.prepareStatement(
                        "INSERT INTO premium_auto_accounts (account_uuid) VALUES (?)")) {
                    grant.setString(1, accountUuid);
                    grant.executeUpdate();
                }
                connection.commit();
                return true;
            } catch (SQLException ex) {
                connection.rollback();
                if ((ex.getSQLState() != null && ex.getSQLState().startsWith("23")) || ex.getErrorCode() == 19) return false;
                throw ex;
            }
        }
    }

    public boolean cancelPremiumClaim(UUID accountUuid) throws SQLException {
        try (Connection connection = pool.getConnection();
                PreparedStatement clear = connection.prepareStatement("DELETE FROM premium_claims WHERE account_uuid = ?")) {
            clear.setString(1, accountUuid.toString());
            return clear.executeUpdate() != 0;
        }
    }

    /** Opt in only after the premium UUID has been linked with proof of possession. */
    public boolean enablePremiumAuto(UUID accountUuid, UUID premiumUuid) throws SQLException {
        if (accountUuid == null || premiumUuid == null) return false;
        try (Connection connection = pool.getConnection()) {
            try (PreparedStatement existing = connection.prepareStatement(
                    "SELECT 1 FROM premium_auto_accounts p JOIN account_identities i "
                    + "ON i.account_uuid = p.account_uuid WHERE p.account_uuid = ? "
                    + "AND i.kind = 'JAVA_PREMIUM' AND i.external_uuid = ?")) {
                existing.setString(1, accountUuid.toString());
                existing.setString(2, premiumUuid.toString());
                try (ResultSet row = existing.executeQuery()) {
                    if (row.next()) return true;
                }
            }
            try (PreparedStatement insert = connection.prepareStatement(
                    "INSERT INTO premium_auto_accounts (account_uuid) "
                    + "SELECT account_uuid FROM account_identities WHERE kind = 'JAVA_PREMIUM' "
                    + "AND account_uuid = ? AND external_uuid = ?")) {
                insert.setString(1, accountUuid.toString());
                insert.setString(2, premiumUuid.toString());
                try { return insert.executeUpdate() == 1; }
                catch (SQLException ex) {
                    if ((ex.getSQLState() != null && ex.getSQLState().startsWith("23")) || ex.getErrorCode() == 19)
                        return false;
                    throw ex;
                }
            }
        }
    }

    public boolean premiumAutoEnabled(UUID accountUuid) throws SQLException {
        try (Connection connection = pool.getConnection();
                PreparedStatement query = connection.prepareStatement(
                        "SELECT 1 FROM premium_auto_accounts WHERE account_uuid = ?")) {
            query.setString(1, accountUuid.toString());
            try (ResultSet row = query.executeQuery()) { return row.next(); }
        }
    }

    /**
     * Shared connection pool, used by companion stores that keep their tables in the same
     * database (for example the anti-abuse counters).
     */
    public javax.sql.DataSource dataSource() {
        return pool;
    }

    /**
     * True when the account belongs to a premium/original player.
     *
     * <p>Premium and original accounts are exempt from the anti-abuse account limit: they were
     * created by the platform itself and never belong to an address that farms accounts.</p>
     */
    public boolean isPremiumOrOriginal(UUID accountUuid) throws SQLException {
        if (accountUuid == null) return false;
        try (Connection connection = pool.getConnection();
                PreparedStatement query = connection.prepareStatement(
                        "SELECT 1 FROM premium_auto_accounts WHERE account_uuid = ? "
                                + "UNION SELECT 1 FROM account_identities WHERE kind = 'JAVA_PREMIUM' "
                                + "AND account_uuid = ? LIMIT 1")) {
            query.setString(1, accountUuid.toString());
            query.setString(2, accountUuid.toString());
            try (ResultSet row = query.executeQuery()) { return row.next(); }
        }
    }

    public boolean insert(VoidAuthAccount account) throws SQLException {
        return insert(account, null, null);
    }

    /** Create the account, reserve its name and bind its already verified identity together. */
    public boolean insert(VoidAuthAccount account, IdentityKind identityKind, UUID externalUuid) throws SQLException {
        if ((identityKind == null) != (externalUuid == null))
            throw new IllegalArgumentException("Identity kind and UUID must be provided together");
        try (Connection connection = pool.getConnection()) {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement insert = connection.prepareStatement(
                        "INSERT INTO accounts (uuid, name, password_hash, created_at) VALUES (?, ?, ?, ?)")) {
                    insert.setString(1, account.uuid().toString());
                    insert.setString(2, account.name());
                    insert.setString(3, account.passwordHash());
                    insert.setLong(4, account.createdAt());
                    insert.executeUpdate();
                }
                try (PreparedStatement reserve = connection.prepareStatement(
                        "INSERT INTO account_name_keys (name_key, account_uuid) VALUES (?, ?)")) {
                    reserve.setString(1, account.name().toLowerCase(java.util.Locale.ROOT));
                    reserve.setString(2, account.uuid().toString());
                    reserve.executeUpdate();
                }
                if (identityKind != null) {
                    try (PreparedStatement bind = connection.prepareStatement(
                            "INSERT INTO account_identities (kind, external_uuid, account_uuid) VALUES (?, ?, ?)")) {
                        bind.setString(1, identityKind.name());
                        bind.setString(2, externalUuid.toString());
                        bind.setString(3, account.uuid().toString());
                        bind.executeUpdate();
                    }
                }
                connection.commit();
                return true;
            } catch (SQLException ex) {
                connection.rollback();
                if ((ex.getSQLState() != null && ex.getSQLState().startsWith("23")) || ex.getErrorCode() == 19) return false;
                throw ex;
            }
        }
    }

    public boolean updateHash(UUID uuid, String expectedHash, String newHash) throws SQLException {
        try (Connection connection = pool.getConnection()) {
            connection.setAutoCommit(false);
            try (PreparedStatement update = connection.prepareStatement(
                    "UPDATE accounts SET password_hash = ? WHERE uuid = ? AND password_hash = ?")) {
                update.setString(1, newHash);
                update.setString(2, uuid.toString());
                update.setString(3, expectedHash);
                if (update.executeUpdate() != 1) {
                    connection.rollback();
                    return false;
                }
                clearTrust(connection, uuid);
                connection.commit();
                return true;
            } catch (SQLException ex) {
                connection.rollback();
                throw ex;
            }
        }
    }

    /** Outcomes of {@link #rename}. */
    public enum RenameResult { RENAMED, UNCHANGED, NOT_FOUND, NAME_TAKEN }

    /**
     * Atomically updates the stored name of an account. Identities, recovery records, premium
     * auto-login grants and every other record keyed by the account UUID are untouched: only the
     * {@code accounts.name} column and the reserved name key change, inside a single transaction.
     *
     * <p>The rename is refused, without modifying any row, when the account does not exist, when
     * the name is invalid, when it already equals the stored name, or when the new name (ignoring
     * letter case) already belongs to a different account: accounts are never merged.</p>
     */
    public RenameResult rename(UUID accountUuid, String newName) throws SQLException {
        if (accountUuid == null || newName == null || !newName.matches("[A-Za-z0-9_]{3,16}"))
            throw new IllegalArgumentException("Invalid account rename");
        String newKey = newName.toLowerCase(java.util.Locale.ROOT);
        try (Connection connection = pool.getConnection()) {
            connection.setAutoCommit(false);
            try {
                String current;
                try (PreparedStatement query = connection.prepareStatement(
                        "SELECT name FROM accounts WHERE uuid = ?")) {
                    query.setString(1, accountUuid.toString());
                    try (ResultSet row = query.executeQuery()) {
                        if (!row.next()) { connection.rollback(); return RenameResult.NOT_FOUND; }
                        current = row.getString(1);
                    }
                }
                if (current.equals(newName)) { connection.rollback(); return RenameResult.UNCHANGED; }
                try (PreparedStatement taken = connection.prepareStatement(
                        "SELECT account_uuid FROM account_name_keys WHERE name_key = ?")) {
                    taken.setString(1, newKey);
                    try (ResultSet row = taken.executeQuery()) {
                        if (row.next() && !accountUuid.toString().equals(row.getString(1))) {
                            connection.rollback();
                            return RenameResult.NAME_TAKEN;
                        }
                    }
                }
                try (PreparedStatement update = connection.prepareStatement(
                        "UPDATE accounts SET name = ? WHERE uuid = ?")) {
                    update.setString(1, newName);
                    update.setString(2, accountUuid.toString());
                    if (update.executeUpdate() != 1) { connection.rollback(); return RenameResult.NOT_FOUND; }
                }
                try (PreparedStatement clear = connection.prepareStatement(
                        "DELETE FROM account_name_keys WHERE account_uuid = ?")) {
                    clear.setString(1, accountUuid.toString());
                    clear.executeUpdate();
                }
                try (PreparedStatement reserve = connection.prepareStatement(
                        "INSERT INTO account_name_keys (name_key, account_uuid) VALUES (?, ?)")) {
                    reserve.setString(1, newKey);
                    reserve.setString(2, accountUuid.toString());
                    reserve.executeUpdate();
                }
                connection.commit();
                return RenameResult.RENAMED;
            } catch (SQLException ex) {
                connection.rollback();
                if ((ex.getSQLState() != null && ex.getSQLState().startsWith("23")) || ex.getErrorCode() == 19)
                    return RenameResult.NAME_TAKEN;
                throw ex;
            }
        }
    }

    public record TrustRecord(String ipTag, String credentialTag, long expiresAt) { }

    public Optional<TrustRecord> trust(UUID uuid) throws SQLException {
        try (Connection connection = pool.getConnection();
                PreparedStatement query = connection.prepareStatement(
                        "SELECT ip_tag, credential_tag, expires_at FROM trusted_logins WHERE uuid = ?")) {
            query.setString(1, uuid.toString());
            try (ResultSet row = query.executeQuery()) {
                return row.next() ? Optional.of(new TrustRecord(row.getString(1), row.getString(2), row.getLong(3)))
                        : Optional.empty();
            }
        }
    }

    public void revokeTrust(UUID uuid) throws SQLException {
        try (Connection connection = pool.getConnection()) { clearTrust(connection, uuid); }
    }

    public boolean rememberLastIp(UUID uuid, String ipTag) throws SQLException {
        if (uuid == null || ipTag == null || !ipTag.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Invalid login address tag");
        try (Connection connection = pool.getConnection()) {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement clear = connection.prepareStatement(
                        "DELETE FROM account_last_ips WHERE account_uuid = ?")) {
                    clear.setString(1, uuid.toString());
                    clear.executeUpdate();
                }
                try (PreparedStatement insert = connection.prepareStatement(
                        "INSERT INTO account_last_ips (account_uuid, ip_tag) SELECT uuid, ? FROM accounts WHERE uuid = ?")) {
                    insert.setString(1, ipTag);
                    insert.setString(2, uuid.toString());
                    if (insert.executeUpdate() != 1) { connection.rollback(); return false; }
                }
                connection.commit();
                return true;
            } catch (SQLException ex) { connection.rollback(); throw ex; }
        }
    }

    public java.util.List<String> namesByLastIpTag(String ipTag) throws SQLException {
        if (ipTag == null || !ipTag.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Invalid login address tag");
        var names = new java.util.ArrayList<String>();
        try (Connection connection = pool.getConnection();
                PreparedStatement query = connection.prepareStatement(
                        "SELECT a.name FROM accounts a JOIN account_last_ips l ON a.uuid = l.account_uuid "
                                + "WHERE l.ip_tag = ? ORDER BY a.name LIMIT 100")) {
            query.setString(1, ipTag);
            try (ResultSet rows = query.executeQuery()) {
                while (rows.next()) names.add(rows.getString(1));
            }
        }
        return java.util.List.copyOf(names);
    }

    public boolean resetRegistration(UUID uuid) throws SQLException {
        try (Connection connection = pool.getConnection()) {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement update = connection.prepareStatement(
                        "UPDATE accounts SET password_hash = ? WHERE uuid = ?")) {
                    update.setString(1, UNREGISTERED_HASH);
                    update.setString(2, uuid.toString());
                    if (update.executeUpdate() != 1) { connection.rollback(); return false; }
                }
                clearTrust(connection, uuid);
                try (PreparedStatement clear = connection.prepareStatement("DELETE FROM account_last_ips WHERE account_uuid = ?")) {
                    clear.setString(1, uuid.toString());
                    clear.executeUpdate();
                }
                try (PreparedStatement clear = connection.prepareStatement(
                        "DELETE FROM recovery_totp WHERE uuid = ?")) {
                    clear.setString(1, uuid.toString());
                    clear.executeUpdate();
                }
                try (PreparedStatement clear = connection.prepareStatement(
                        "DELETE FROM premium_claims WHERE account_uuid = ?")) {
                    clear.setString(1, uuid.toString());
                    clear.executeUpdate();
                }
                connection.commit();
                return true;
            } catch (SQLException ex) { connection.rollback(); throw ex; }
        }
    }

    public boolean rememberTrust(UUID uuid, String ipTag, String credentialTag, long expiresAt) throws SQLException {
        if (ipTag == null || !ipTag.matches("[0-9a-f]{64}") || credentialTag == null
                || !credentialTag.matches("[0-9a-f]{64}") || expiresAt <= 0)
            throw new IllegalArgumentException("Invalid trusted login");
        try (Connection connection = pool.getConnection()) {
            connection.setAutoCommit(false);
            try {
                clearTrust(connection, uuid);
                try (PreparedStatement insert = connection.prepareStatement(
                        "INSERT INTO trusted_logins (uuid, ip_tag, credential_tag, expires_at) SELECT uuid, ?, ?, ? FROM accounts WHERE uuid = ?")) {
                    insert.setString(1, ipTag);
                    insert.setString(2, credentialTag);
                    insert.setLong(3, expiresAt);
                    insert.setString(4, uuid.toString());
                    if (insert.executeUpdate() != 1) {
                        connection.rollback();
                        return false;
                    }
                }
                connection.commit();
                return true;
            } catch (SQLException ex) {
                connection.rollback();
                throw ex;
            }
        }
    }

    private static void clearTrust(Connection connection, UUID uuid) throws SQLException {
        try (PreparedStatement clear = connection.prepareStatement("DELETE FROM trusted_logins WHERE uuid = ?")) {
            clear.setString(1, uuid.toString());
            clear.executeUpdate();
        }
    }

    public record RecoveryRecord(byte[] secretCipher, long lastCounter) {
        public RecoveryRecord { secretCipher = secretCipher.clone(); }
        @Override public byte[] secretCipher() { return secretCipher.clone(); }
    }

    public Optional<RecoveryRecord> recovery(UUID uuid) throws SQLException {
        try (Connection connection = pool.getConnection();
                PreparedStatement query = connection.prepareStatement(
                        "SELECT secret_cipher, last_counter FROM recovery_totp WHERE uuid = ?")) {
            query.setString(1, uuid.toString());
            try (ResultSet row = query.executeQuery()) {
                return row.next() ? Optional.of(new RecoveryRecord(row.getBytes(1), row.getLong(2)))
                        : Optional.empty();
            }
        }
    }

    public boolean saveRecovery(UUID uuid, byte[] secretCipher, long confirmedCounter) throws SQLException {
        if (secretCipher == null || secretCipher.length != 48 || confirmedCounter < 0)
            throw new IllegalArgumentException("Invalid recovery enrollment");
        try (Connection connection = pool.getConnection()) {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement delete = connection.prepareStatement("DELETE FROM recovery_totp WHERE uuid = ?")) {
                    delete.setString(1, uuid.toString());
                    delete.executeUpdate();
                }
                try (PreparedStatement insert = connection.prepareStatement(
                        "INSERT INTO recovery_totp (uuid, secret_cipher, last_counter) SELECT uuid, ?, ? FROM accounts WHERE uuid = ?")) {
                    insert.setBytes(1, secretCipher);
                    insert.setLong(2, confirmedCounter);
                    insert.setString(3, uuid.toString());
                    if (insert.executeUpdate() != 1) {
                        connection.rollback();
                        return false;
                    }
                }
                connection.commit();
                return true;
            } catch (SQLException ex) {
                connection.rollback();
                throw ex;
            }
        }
    }

    public boolean recoverPassword(UUID uuid, long previousCounter, long matchedCounter,
            String expectedHash, String newHash) throws SQLException {
        if (matchedCounter <= previousCounter) return false;
        try (Connection connection = pool.getConnection()) {
            connection.setAutoCommit(false);
            try {
                try (PreparedStatement updateCode = connection.prepareStatement(
                        "UPDATE recovery_totp SET last_counter = ? WHERE uuid = ? AND last_counter = ?")) {
                    updateCode.setLong(1, matchedCounter);
                    updateCode.setString(2, uuid.toString());
                    updateCode.setLong(3, previousCounter);
                    if (updateCode.executeUpdate() != 1) {
                        connection.rollback();
                        return false;
                    }
                }
                try (PreparedStatement updatePassword = connection.prepareStatement(
                        "UPDATE accounts SET password_hash = ? WHERE uuid = ? AND password_hash = ?")) {
                    updatePassword.setString(1, newHash);
                    updatePassword.setString(2, uuid.toString());
                    updatePassword.setString(3, expectedHash);
                    if (updatePassword.executeUpdate() != 1) {
                        connection.rollback();
                        return false;
                    }
                }
                clearTrust(connection, uuid);
                connection.commit();
                return true;
            } catch (SQLException ex) {
                connection.rollback();
                throw ex;
            }
        }
    }

    public boolean delete(UUID uuid, String expectedHash) throws SQLException {
        try (Connection connection = pool.getConnection()) {
            connection.setAutoCommit(false);
            try (PreparedStatement delete = connection.prepareStatement("DELETE FROM accounts WHERE uuid = ? AND password_hash = ?")) {
                delete.setString(1, uuid.toString());
                delete.setString(2, expectedHash);
                if (delete.executeUpdate() != 1) {
                    connection.rollback();
                    return false;
                }
                try (PreparedStatement clear = connection.prepareStatement("DELETE FROM recovery_totp WHERE uuid = ?")) {
                    clear.setString(1, uuid.toString());
                    clear.executeUpdate();
                }
                clearTrust(connection, uuid);
                try (PreparedStatement clear = connection.prepareStatement(
                        "DELETE FROM account_last_ips WHERE account_uuid = ?")) {
                    clear.setString(1, uuid.toString());
                    clear.executeUpdate();
                }
                try (PreparedStatement clear = connection.prepareStatement("DELETE FROM premium_claims WHERE account_uuid = ?")) {
                    clear.setString(1, uuid.toString());
                    clear.executeUpdate();
                }
                try (PreparedStatement clear = connection.prepareStatement("DELETE FROM premium_auto_accounts WHERE account_uuid = ?")) {
                    clear.setString(1, uuid.toString());
                    clear.executeUpdate();
                }
                try (PreparedStatement clear = connection.prepareStatement("DELETE FROM account_identities WHERE account_uuid = ?")) {
                    clear.setString(1, uuid.toString());
                    clear.executeUpdate();
                }
                try (PreparedStatement clear = connection.prepareStatement("DELETE FROM account_name_keys WHERE account_uuid = ?")) {
                    clear.setString(1, uuid.toString());
                    clear.executeUpdate();
                }
                connection.commit();
                return true;
            } catch (SQLException ex) {
                connection.rollback();
                throw ex;
            }
        }
    }

    @Override public void close() { pool.close(); }

    public java.util.List<dev.voidauth.api.VoidAuthApi.VoidAuthAccountInfo> list(int offset, int limit) throws SQLException {
        if (offset < 0 || limit < 1 || limit > 100) throw new IllegalArgumentException("Invalid account page");
        var result = new java.util.ArrayList<dev.voidauth.api.VoidAuthApi.VoidAuthAccountInfo>();
        try (Connection connection = pool.getConnection();
                PreparedStatement query = connection.prepareStatement(
                        "SELECT uuid, name, created_at FROM accounts ORDER BY uuid LIMIT ? OFFSET ?")) {
            query.setInt(1, limit);
            query.setInt(2, offset);
            try (ResultSet rows = query.executeQuery()) {
                while (rows.next()) result.add(new dev.voidauth.api.VoidAuthApi.VoidAuthAccountInfo(
                        UUID.fromString(rows.getString(1)), rows.getString(2), rows.getLong(3)));
            }
        }
        return java.util.List.copyOf(result);
    }

    public record VoidAuthPoolStatus(boolean closed, int active, int idle, int waiting) { }

    public VoidAuthPoolStatus status() {
        var bean = pool.getHikariPoolMXBean();
        return new VoidAuthPoolStatus(pool.isClosed(), bean == null ? 0 : bean.getActiveConnections(),
                bean == null ? 0 : bean.getIdleConnections(), bean == null ? 0 : bean.getThreadsAwaitingConnection());
    }
}
