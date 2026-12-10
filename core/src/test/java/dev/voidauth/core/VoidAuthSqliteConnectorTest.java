package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The SQLite connector opens sources read-only, discovers schemas and caps row streams. */
final class VoidAuthSqliteConnectorTest {

    @TempDir Path directory;

    private Path fixture(String name) throws Exception {
        Path file = directory.resolve(name);
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
                Statement statement = connection.createStatement()) {
            statement.execute("CREATE TABLE Accounts (ID INTEGER, Name TEXT, Password TEXT)");
            statement.execute("INSERT INTO Accounts VALUES (1, 'Steve', 'hash-one')");
            statement.execute("INSERT INTO Accounts VALUES (2, 'Alex', 'hash-two')");
            statement.execute("CREATE TABLE other (x TEXT)");
        }
        return file;
    }

    private static String sha256(Path file) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file));
        return java.util.HexFormat.of().formatHex(digest);
    }

    @Test void discoversTablesAndLowercasedColumns() throws Exception {
        Path file = fixture("source.db");
        try (VoidAuthSqliteConnector connector = new VoidAuthSqliteConnector(file)) {
            assertEquals("sqlite", connector.protocol());
            assertEquals("source.db", connector.sourceLabel());
            List<VoidAuthSourceConnector.DiscoveredTable> tables = connector.discover();
            assertEquals(2, tables.size());
            VoidAuthSourceConnector.DiscoveredTable accounts = tables.stream()
                    .filter(t -> t.name().equalsIgnoreCase("accounts")).findFirst().orElseThrow();
            assertEquals(List.of("id", "name", "password"), accounts.columns());
        }
    }

    @Test void streamsRowsWithLowercasedKeysAndQuotedIdentifiers() throws Exception {
        Path file = fixture("source.db");
        try (VoidAuthSqliteConnector connector = new VoidAuthSqliteConnector(file)) {
            List<Map<String, Object>> rows = new ArrayList<>();
            // mixed-case identifiers are quoted, so the read works regardless of source casing
            connector.read("ACCOUNTS", List.of("Name", "PASSWORD"), 10, rows::add);
            assertEquals(2, rows.size());
            assertEquals("Steve", rows.get(0).get("name"));
            assertEquals("hash-one", rows.get(0).get("password"));
            assertEquals("hash-two", rows.get(1).get("password"));
        }
    }

    @Test void rowCapThrowsInsteadOfLoadingEverything() throws Exception {
        Path file = fixture("source.db");
        try (VoidAuthSqliteConnector connector = new VoidAuthSqliteConnector(file)) {
            List<Map<String, Object>> rows = new ArrayList<>();
            var error = assertThrows(VoidAuthImportSourceException.class,
                    () -> connector.read("Accounts", List.of("name"), 1, rows::add));
            assertTrue(error.getMessage().contains("Too many rows"));
        }
    }

    @Test void missingFileIsRejectedAndNeverCreated() {
        Path missing = directory.resolve("does-not-exist.db");
        assertThrows(VoidAuthImportSourceException.class, () -> new VoidAuthSqliteConnector(missing));
        assertFalse(Files.exists(missing), "mode=ro must not create the source file");
    }

    @Test void sourceFileIsNeverModified() throws Exception {
        Path file = fixture("source.db");
        String before = sha256(file);
        try (VoidAuthSqliteConnector connector = new VoidAuthSqliteConnector(file)) {
            connector.discover();
            List<Map<String, Object>> rows = new ArrayList<>();
            connector.read("Accounts", List.of("id", "name", "password"), 100, rows::add);
            assertEquals(2, rows.size());
        }
        assertEquals(before, sha256(file), "read-only open must not touch the file bytes");
    }

    @Test void readOnlyUriRejectsWrites() throws Exception {
        Path file = fixture("source.db");
        // the exact URI form the connector builds must refuse writes at the driver level
        String uri = "jdbc:sqlite:file:" + file.toAbsolutePath().normalize().toString().replace('\\', '/')
                + "?mode=ro";
        try (Connection connection = DriverManager.getConnection(uri);
                Statement statement = connection.createStatement()) {
            assertThrows(SQLException.class,
                    () -> statement.executeUpdate("INSERT INTO Accounts VALUES (3, 'Eve', 'x')"));
            assertThrows(SQLException.class, () -> statement.executeUpdate("DROP TABLE Accounts"));
        }
        // and the data is intact afterwards
        try (VoidAuthSqliteConnector connector = new VoidAuthSqliteConnector(file)) {
            List<Map<String, Object>> rows = new ArrayList<>();
            connector.read("Accounts", List.of("name"), 100, rows::add);
            assertEquals(2, rows.size());
        }
    }

    @Test void unknownTableFailsClosed() throws Exception {
        Path file = fixture("source.db");
        try (VoidAuthSqliteConnector connector = new VoidAuthSqliteConnector(file)) {
            assertThrows(VoidAuthImportSourceException.class,
                    () -> connector.read("NoSuchTable", List.of("name"), 10, row -> { }));
        }
    }
}
