/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthRecoveryMigrationTest {
    @TempDir Path directory;

    @Test void addsRecoveryTableWithoutLosingVersionOneAccount() throws Exception {
        Path file = directory.resolve("legacy.db");
        String url = "jdbc:sqlite:" + file;
        UUID uuid = UUID.randomUUID();
        try (var connection = DriverManager.getConnection(url); var sql = connection.createStatement()) {
            sql.executeUpdate("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY)");
            sql.executeUpdate("INSERT INTO schema_migrations VALUES (1)");
            sql.executeUpdate("CREATE TABLE accounts (uuid VARCHAR(36) PRIMARY KEY, name VARCHAR(16) NOT NULL UNIQUE, password_hash VARCHAR(256) NOT NULL, created_at BIGINT NOT NULL)");
            try (var insert = connection.prepareStatement("INSERT INTO accounts VALUES (?, ?, ?, ?)")) {
                insert.setString(1, uuid.toString());
                insert.setString(2, "OldPlayer");
                insert.setString(3, "old-hash");
                insert.setLong(4, 123);
                insert.executeUpdate();
            }
        }
        try (var store = VoidAuthAccountStore.sqlite(file, 1)) {
            assertEquals("OldPlayer", store.find(uuid).orElseThrow().name());
        }
        try (var connection = DriverManager.getConnection(url); var sql = connection.createStatement();
                var versions = sql.executeQuery("SELECT version FROM schema_migrations ORDER BY version")) {
            assertTrue(versions.next());
            assertEquals(1, versions.getInt(1));
            assertTrue(versions.next());
            assertEquals(2, versions.getInt(1));
            assertTrue(versions.next());
            assertEquals(3, versions.getInt(1));
            assertTrue(versions.next());
            assertEquals(4, versions.getInt(1));
            assertTrue(versions.next());
            assertEquals(5, versions.getInt(1));
            assertTrue(versions.next());
            assertEquals(6, versions.getInt(1));
            assertTrue(versions.next());
            assertEquals(7, versions.getInt(1));
            assertTrue(versions.next());
            assertEquals(8, versions.getInt(1));
            assertFalse(versions.next());
        }
        try (var connection = DriverManager.getConnection(url); var sql = connection.createStatement();
                var columns = sql.executeQuery("SELECT uuid, secret_cipher, last_counter FROM recovery_totp")) {
            assertFalse(columns.next());
        }
        try (var connection = DriverManager.getConnection(url); var sql = connection.createStatement();
                var rows = sql.executeQuery("SELECT account_uuid, ip_tag FROM account_last_ips")) {
            assertFalse(rows.next());
        }
        try (var connection = DriverManager.getConnection(url); var sql = connection.createStatement();
                var rows = sql.executeQuery("SELECT uuid, ip_tag, credential_tag, expires_at FROM trusted_logins")) {
            assertFalse(rows.next());
        }
        try (var store = VoidAuthAccountStore.sqlite(file, 1)) {
            assertEquals(uuid, store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, uuid).orElseThrow());
            assertEquals(uuid, store.findByName("oldplayer").orElseThrow().uuid());
        }
    }
}
