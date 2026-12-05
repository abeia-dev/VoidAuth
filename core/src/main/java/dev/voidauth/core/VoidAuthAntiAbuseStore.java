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
import java.util.Objects;
import java.util.UUID;
import javax.sql.DataSource;

/**
 * Persistence of the anti-abuse counters.
 *
 * <p>The table lives in the same database as the accounts and is created with
 * {@code CREATE TABLE IF NOT EXISTS}, so opening an existing database never rewrites it and the
 * numbered migration control of {@link VoidAuthAccountStore} stays untouched.</p>
 *
 * <p>Only keyed tags are stored: the address itself never reaches the database.</p>
 */
public final class VoidAuthAntiAbuseStore implements AutoCloseable {
    private final DataSource dataSource;
    private final boolean ownsDataSource;

    /** Uses an existing pool, typically the one owned by {@link VoidAuthAccountStore}. */
    public VoidAuthAntiAbuseStore(DataSource dataSource) throws SQLException {
        this(dataSource, false);
    }

    private VoidAuthAntiAbuseStore(DataSource dataSource, boolean ownsDataSource) throws SQLException {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
        this.ownsDataSource = ownsDataSource;
        ensureSchema();
    }

    /** Opens a dedicated SQLite pool, used by tests and standalone deployments. */
    public static VoidAuthAntiAbuseStore sqlite(Path database, int poolSize) throws Exception {
        Path absolute = database.toAbsolutePath().normalize();
        Files.createDirectories(absolute.getParent());
        HikariConfig config = new HikariConfig();
        config.setJdbcUrl("jdbc:sqlite:" + absolute);
        config.setMaximumPoolSize(1);
        config.setPoolName("VoidAuth-anti-abuse");
        config.setConnectionTimeout(10000);
        HikariDataSource pool = new HikariDataSource(config);
        try {
            return new VoidAuthAntiAbuseStore(pool, true);
        } catch (SQLException ex) {
            pool.close();
            throw ex;
        }
    }

    /** Creates the table and its index when they are missing. */
    public void ensureSchema() throws SQLException {
        try (Connection connection = dataSource.getConnection(); Statement statement = connection.createStatement()) {
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS anti_abuse_ip_accounts ("
                    + "ip_tag VARCHAR(64) NOT NULL, account_uuid VARCHAR(36) NOT NULL, "
                    + "created_at BIGINT NOT NULL, PRIMARY KEY (ip_tag, account_uuid))");
            statement.executeUpdate("CREATE INDEX IF NOT EXISTS anti_abuse_ip_accounts_recent "
                    + "ON anti_abuse_ip_accounts (ip_tag, created_at)");
        }
    }

    /**
     * Records a new account created from the address behind {@code ipTag}.
     *
     * @return true when the account was inserted, false when it was already known
     */
    public boolean recordAccount(String ipTag, UUID accountUuid, long createdAt) throws SQLException {
        validateTag(ipTag);
        Objects.requireNonNull(accountUuid, "accountUuid");
        try (Connection connection = dataSource.getConnection();
                PreparedStatement insert = connection.prepareStatement(
                        "INSERT INTO anti_abuse_ip_accounts (ip_tag, account_uuid, created_at) VALUES (?, ?, ?)")) {
            insert.setString(1, ipTag);
            insert.setString(2, accountUuid.toString());
            insert.setLong(3, createdAt);
            return insert.executeUpdate() == 1;
        } catch (SQLException ex) {
            // The primary key already holds this pair: the account was counted before.
            if ("23000".equals(ex.getSQLState()) || "23505".equals(ex.getSQLState())) return false;
            throw ex;
        }
    }

    /** Number of accounts ever recorded for the given tag. */
    public int countAccounts(String ipTag) throws SQLException {
        validateTag(ipTag);
        try (Connection connection = dataSource.getConnection();
                PreparedStatement query = connection.prepareStatement(
                        "SELECT COUNT(*) FROM anti_abuse_ip_accounts WHERE ip_tag = ?")) {
            query.setString(1, ipTag);
            try (ResultSet rows = query.executeQuery()) {
                return rows.next() ? rows.getInt(1) : 0;
            }
        }
    }

    /** Number of accounts recorded for the given tag since the given instant. */
    public int countAccountsSince(String ipTag, long sinceEpochMillis) throws SQLException {
        validateTag(ipTag);
        try (Connection connection = dataSource.getConnection();
                PreparedStatement query = connection.prepareStatement(
                        "SELECT COUNT(*) FROM anti_abuse_ip_accounts WHERE ip_tag = ? AND created_at >= ?")) {
            query.setString(1, ipTag);
            query.setLong(2, sinceEpochMillis);
            try (ResultSet rows = query.executeQuery()) {
                return rows.next() ? rows.getInt(1) : 0;
            }
        }
    }

    /** Removes every trace of an account, used when the account itself is removed. */
    public void removeAccount(UUID accountUuid) throws SQLException {
        Objects.requireNonNull(accountUuid, "accountUuid");
        try (Connection connection = dataSource.getConnection();
                PreparedStatement delete = connection.prepareStatement(
                        "DELETE FROM anti_abuse_ip_accounts WHERE account_uuid = ?")) {
            delete.setString(1, accountUuid.toString());
            delete.executeUpdate();
        }
    }

    @Override public void close() {
        if (ownsDataSource && dataSource instanceof AutoCloseable closeable) {
            try {
                closeable.close();
            } catch (Exception ignored) {
                // The pool is being discarded anyway.
            }
        }
    }

    private static void validateTag(String ipTag) {
        if (ipTag == null || !ipTag.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid address tag");
        }
    }
}
