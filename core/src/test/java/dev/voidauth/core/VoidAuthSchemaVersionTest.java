/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.SQLException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

final class VoidAuthSchemaVersionTest {
    @TempDir Path directory;

    @Test void refusesFutureSchemaWithoutChangingItsVersion() throws Exception {
        Path file = directory.resolve("future.db");
        String url = "jdbc:sqlite:" + file;
        try (var connection = DriverManager.getConnection(url); var sql = connection.createStatement()) {
            sql.executeUpdate("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY)");
            sql.executeUpdate("INSERT INTO schema_migrations VALUES (99)");
        }
        assertThrows(SQLException.class, () -> VoidAuthAccountStore.sqlite(file, 1));
        try (var connection = DriverManager.getConnection(url); var sql = connection.createStatement();
                var rows = sql.executeQuery("SELECT version FROM schema_migrations")) {
            assertTrue(rows.next());
            assertEquals(99, rows.getInt(1));
            assertFalse(rows.next());
        }
    }
}
