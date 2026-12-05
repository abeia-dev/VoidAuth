package dev.voidauth.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Reads account rows from a SQLite database file using the public table/column schema of the source
 * plugin. Table and column candidates are probed case-insensitively, so the documented variants of
 * each schema (for example AuthMe's {@code authme} table or nLogin's {@code nlogin} table) are
 * accepted without reading any proprietary code.
 */
public final class VoidAuthSqliteImportReader implements VoidAuthImportReader {

    private static final int MAX_ROWS = 100_000;

    /** Column candidates for one source, in priority order. */
    private record Spec(String[] tables, String[] nameCols, String[] passwordCols, String[] uuidCols,
            String[] premiumUuidCols, String[] premiumFlagCols, String[] createdCols) { }

    private static final Spec OPENLOGIN = new Spec(
            new String[] {"openlogin"},
            new String[] {"realname", "name"},
            new String[] {"password", "pass", "hash"},
            new String[0], new String[0], new String[0],
            new String[] {"regdate", "lastlogin", "created_at"});

    private static final Spec LIBRELOGIN = new Spec(
            new String[] {"librelogin", "openlogin"},
            new String[] {"realname", "name"},
            new String[] {"password", "pass", "hash"},
            new String[0], new String[0], new String[0],
            new String[] {"regdate", "lastlogin", "created_at"});

    private static final Spec NLOGIN = new Spec(
            new String[] {"nlogin"},
            new String[] {"last_name", "realname", "name", "username"},
            new String[] {"password", "pass"},
            new String[] {"unique_id", "uuid"},
            new String[] {"mojang_id", "premium_uuid"},
            new String[] {"premium"},
            new String[] {"creation_date", "last_seen", "regdate"});

    private static final Spec AUTHME = new Spec(
            new String[] {"authme"},
            new String[] {"realname", "username", "name"},
            new String[] {"password", "pass"},
            new String[0], new String[0], new String[0],
            new String[] {"regdate", "lastlogin"});

    private static final Spec FASTLOGIN = new Spec(
            new String[] {"premium", "fastlogin"},
            new String[] {"name", "username", "realname"},
            new String[0],
            new String[] {"uuid", "unique_id"},
            new String[] {"uuid", "unique_id", "mojang_id"},
            new String[] {"premium"},
            new String[] {"lastlogin", "last_seen", "regdate", "created_at"});

    private final VoidAuthLegacyImport.Source source;
    private final Spec spec;
    private final Clock clock;

    private VoidAuthSqliteImportReader(VoidAuthLegacyImport.Source source, Spec spec, Clock clock) {
        this.source = source;
        this.spec = spec;
        this.clock = clock;
    }

    public static VoidAuthImportReader forSource(VoidAuthLegacyImport.Source source) {
        return forSource(source, Clock.systemUTC());
    }

    public static VoidAuthImportReader forSource(VoidAuthLegacyImport.Source source, Clock clock) {
        Spec spec = switch (source) {
            case OPENLOGIN -> OPENLOGIN;
            case LIBRELOGIN -> LIBRELOGIN;
            case NLOGIN -> NLOGIN;
            case AUTHME -> AUTHME;
            case FASTLOGIN -> FASTLOGIN;
            default -> throw new IllegalArgumentException("Source " + source + " is not a SQLite source");
        };
        return new VoidAuthSqliteImportReader(source, spec, clock);
    }

    @Override
    public List<VoidAuthLegacyImport.Row> read(Path file) throws SQLException,
            VoidAuthLegacyImport.InvalidSourceException {
        if (file == null || !Files.isRegularFile(file)) {
            throw new VoidAuthLegacyImport.InvalidSourceException("Import file not found: " + file);
        }
        String url = "jdbc:sqlite:" + file.toAbsolutePath().normalize();
        List<VoidAuthLegacyImport.Row> rows = new ArrayList<>();
        try (Connection connection = DriverManager.getConnection(url)) {
            String table = findTable(connection);
            if (table == null) {
                throw new VoidAuthLegacyImport.InvalidSourceException("No " + source.name().toLowerCase(Locale.ROOT)
                        + " table (looked for " + String.join(", ", spec.tables()) + ") in " + file.getFileName());
            }
            try (Statement statement = connection.createStatement();
                    ResultSet result = statement.executeQuery("SELECT * FROM \"" + table + "\"")) {
                ResultSetMetaData meta = result.getMetaData();
                Map<String, Integer> columns = new HashMap<>();
                for (int index = 1; index <= meta.getColumnCount(); index++) {
                    columns.putIfAbsent(meta.getColumnLabel(index).toLowerCase(Locale.ROOT), index);
                }
                int name = pick(columns, spec.nameCols());
                int password = pick(columns, spec.passwordCols());
                int uuid = pick(columns, spec.uuidCols());
                int premiumUuid = pick(columns, spec.premiumUuidCols());
                int premiumFlag = pick(columns, spec.premiumFlagCols());
                int created = pick(columns, spec.createdCols());
                if (name < 0) {
                    throw new VoidAuthLegacyImport.InvalidSourceException("Table " + table + " in "
                            + file.getFileName() + " has no name column (looked for "
                            + String.join(", ", spec.nameCols()) + ")");
                }
                while (result.next()) {
                    if (rows.size() >= MAX_ROWS) {
                        throw new VoidAuthLegacyImport.InvalidSourceException("Too many rows in " + file.getFileName());
                    }
                    rows.add(toRow(result, name, password, uuid, premiumUuid, premiumFlag, created));
                }
            }
        } catch (SQLException ex) {
            throw new VoidAuthLegacyImport.InvalidSourceException(
                    "Cannot read " + source.name().toLowerCase(Locale.ROOT) + " database " + file.getFileName()
                            + ": " + ex.getMessage(), ex);
        }
        return rows;
    }

    private VoidAuthLegacyImport.Row toRow(ResultSet result, int name, int password, int uuid,
            int premiumUuid, int premiumFlag, int created) throws SQLException {
        String playerName = text(result, name);
        String passwordValue = password >= 0 ? text(result, password) : null;
        UUID accountUuid = VoidAuthLegacyImport.parseUuid(text(result, uuid));
        UUID premium = VoidAuthLegacyImport.parseUuid(text(result, premiumUuid));
        boolean flag = premiumFlag >= 0 && truthy(text(result, premiumFlag));
        // nLogin marks premium accounts with a flag plus the Mojang UUID; FastLogin stores only
        // verified premium UUIDs, so its UUID column doubles as the premium identity.
        if (source == VoidAuthLegacyImport.Source.FASTLOGIN && premium == null) premium = accountUuid;
        if (source == VoidAuthLegacyImport.Source.NLOGIN && !flag) premium = null;
        Object createdRaw = created >= 0 ? result.getObject(created) : null;
        long createdAt = VoidAuthLegacyImport.normalizeTimestamp(createdRaw, clock);
        return new VoidAuthLegacyImport.Row(accountUuid, playerName, passwordValue, createdAt, premium);
    }

    private static String text(ResultSet result, int index) throws SQLException {
        if (index < 0) return null;
        String value = result.getString(index);
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static boolean truthy(String value) {
        if (value == null) return false;
        String lower = value.toLowerCase(Locale.ROOT);
        return lower.equals("1") || lower.equals("true") || lower.equals("yes") || lower.equals("on");
    }

    private String findTable(Connection connection) throws SQLException {
        List<String> existing = new ArrayList<>();
        try (Statement statement = connection.createStatement();
                ResultSet result = statement.executeQuery(
                        "SELECT name FROM sqlite_master WHERE type = 'table'")) {
            while (result.next()) existing.add(result.getString(1));
        }
        for (String candidate : spec.tables()) {
            for (String table : existing) {
                if (table.equalsIgnoreCase(candidate)) return table;
            }
        }
        return null;
    }

    private static int pick(Map<String, Integer> columns, String[] candidates) {
        for (String candidate : candidates) {
            Integer index = columns.get(candidate.toLowerCase(Locale.ROOT));
            if (index != null) return index;
        }
        return -1;
    }
}
