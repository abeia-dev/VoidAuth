package dev.voidauth.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Read-only connector for SQLite source files. The database is opened through a URI with
 * {@code mode=ro} (and {@code PRAGMA query_only=ON} as defense in depth), so the source can never
 * be modified, created or locked mutably by the importer. Never open a live database with
 * {@code immutable=1}: in WAL mode that would silently read a stale/corrupt snapshot — use the
 * SQLite backup API or a consistent copy for live files.
 */
public final class VoidAuthSqliteConnector implements VoidAuthSourceConnector {

    private final Path file;
    private final Connection connection;

    public VoidAuthSqliteConnector(Path file) throws VoidAuthImportSourceException {
        if (file == null || !Files.isRegularFile(file)) {
            throw new VoidAuthImportSourceException("Import file not found: " + file);
        }
        this.file = file.toAbsolutePath().normalize();
        try {
            this.connection = DriverManager.getConnection("jdbc:sqlite:" + uriPath(this.file) + "?mode=ro");
            try (Statement statement = connection.createStatement()) {
                statement.execute("PRAGMA query_only = ON");
                statement.execute("PRAGMA busy_timeout = 5000");
            }
        } catch (SQLException ex) {
            throw new VoidAuthImportSourceException(
                    "Cannot open " + this.file.getFileName() + " read-only: " + ex.getMessage(), ex);
        }
    }

    /** URI filename form understood by sqlite-jdbc, with the path percent-encoded. */
    private static String uriPath(Path file) {
        String path = file.toString().replace('\\', '/');
        StringBuilder sb = new StringBuilder("file:");
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '/' || c == '.' || c == '_' || c == '-' || c == ':') {
                sb.append(c);
            } else {
                sb.append(String.format(Locale.ROOT, "%%%02X", (int) c));
            }
        }
        return sb.toString();
    }

    @Override
    public String protocol() {
        return "sqlite";
    }

    /** A readable label for reports: the file name only. */
    public String sourceLabel() {
        return file.getFileName().toString();
    }

    @Override
    public List<DiscoveredTable> discover() throws VoidAuthImportSourceException {
        List<DiscoveredTable> tables = new ArrayList<>();
        try (Statement statement = connection.createStatement();
                ResultSet rows = statement.executeQuery(
                        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")) {
            while (rows.next()) {
                String table = rows.getString(1);
                tables.add(new DiscoveredTable(table, columnsOf(table)));
            }
        } catch (SQLException ex) {
            throw new VoidAuthImportSourceException("Cannot list tables in " + file.getFileName(), ex);
        }
        return tables;
    }

    private List<String> columnsOf(String table) throws SQLException {
        List<String> columns = new ArrayList<>();
        try (Statement statement = connection.createStatement();
                ResultSet rows = statement.executeQuery("PRAGMA table_info(" + quote(table) + ")")) {
            while (rows.next()) {
                columns.add(rows.getString("name").toLowerCase(Locale.ROOT));
            }
        }
        return columns;
    }

    @Override
    public void read(String table, List<String> columns, int maxRows, RowConsumer consumer)
            throws VoidAuthImportSourceException {
        if (maxRows < 1) throw new VoidAuthImportSourceException("maxRows must be positive");
        StringBuilder sql = new StringBuilder("SELECT ");
        for (int i = 0; i < columns.size(); i++) {
            if (i > 0) sql.append(", ");
            sql.append(quote(columns.get(i)));
        }
        sql.append(" FROM ").append(quote(table)).append(" LIMIT ?");
        try (PreparedStatement statement = connection.prepareStatement(sql.toString())) {
            statement.setInt(1, maxRows + 1); // one extra row detects overflow
            try (ResultSet rows = statement.executeQuery()) {
                int count = 0;
                while (rows.next()) {
                    if (count >= maxRows) {
                        throw new VoidAuthImportSourceException("Too many rows in " + table
                                + " (more than " + maxRows + ")");
                    }
                    Map<String, Object> row = new LinkedHashMap<>();
                    for (int i = 0; i < columns.size(); i++) {
                        row.put(columns.get(i).toLowerCase(Locale.ROOT), rows.getObject(i + 1));
                    }
                    consumer.row(row);
                    count++;
                }
            }
        } catch (SQLException ex) {
            throw new VoidAuthImportSourceException("Cannot read table " + table + " in "
                    + file.getFileName() + ": " + ex.getMessage(), ex);
        }
    }

    /** Quotes an identifier; callers must have validated it against the profile identifier pattern. */
    private static String quote(String identifier) {
        return '"' + identifier.replace("\"", "\"\"") + '"';
    }

    @Override
    public void close() {
        try {
            connection.close();
        } catch (SQLException ignored) {
            // closing a read-only source must never fail the import
        }
    }
}
