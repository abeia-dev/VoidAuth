/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Clock;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthAccountNameKeyTest {
    @TempDir Path directory;

    @Test void preservesDisplayCaseButReservesNameIgnoringCase() throws Exception {
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("names.db"), 1)) {
            var auth = new VoidAuthAuthService(store, new VoidAuthPasswordStorage(8192, 1, 1), Clock.systemUTC());
            UUID first = UUID.randomUUID();
            UUID second = UUID.randomUUID();
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(first, "MixedCase",
                    "strong-password".toCharArray(), "strong-password".toCharArray()));
            assertEquals("MixedCase", store.findByName("mixedcase").orElseThrow().name());
            assertEquals(VoidAuthAuthService.Result.ALREADY_REGISTERED, auth.register(second, "MIXEDCASE",
                    "strong-password".toCharArray(), "strong-password".toCharArray()));
            assertTrue(store.find(second).isEmpty());
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.unregister(first, "strong-password".toCharArray(), "strong-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(second, "MIXEDCASE",
                    "strong-password".toCharArray(), "strong-password".toCharArray()));
        }
    }

    @Test void concurrentCaseVariantsCannotBothRegister() throws Exception {
        var workers = Executors.newFixedThreadPool(2);
        try (var store = new VoidAuthAccountStore("jdbc:h2:" + directory.resolve("concurrent").toAbsolutePath(), "sa", "", 4)) {
            var gate = new java.util.concurrent.CountDownLatch(1);
            Callable<Boolean> first = () -> { gate.await(); return store.insert(new VoidAuthAccount(UUID.randomUUID(), "RaceName", "hash", 1)); };
            Callable<Boolean> second = () -> { gate.await(); return store.insert(new VoidAuthAccount(UUID.randomUUID(), "racename", "hash", 1)); };
            var a = workers.submit(first);
            var b = workers.submit(second);
            gate.countDown();
            assertNotEquals(a.get(), b.get());
            assertTrue(store.findByName("RACENAME").isPresent());
        } finally {
            workers.shutdownNow();
        }
    }

    @Test void rejectsLegacyCaseCollisionWithoutDeletingAccounts() throws Exception {
        Path file = directory.resolve("collision.db");
        String url = "jdbc:sqlite:" + file;
        try (var connection = DriverManager.getConnection(url); var sql = connection.createStatement()) {
            sql.executeUpdate("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY)");
            sql.executeUpdate("INSERT INTO schema_migrations VALUES (1), (2), (3), (4)");
            sql.executeUpdate("CREATE TABLE accounts (uuid VARCHAR(36) PRIMARY KEY, name VARCHAR(16) NOT NULL UNIQUE, password_hash VARCHAR(256) NOT NULL, created_at BIGINT NOT NULL)");
            try (var insert = connection.prepareStatement("INSERT INTO accounts VALUES (?, ?, 'hash', 1)")) {
                insert.setString(1, UUID.randomUUID().toString());
                insert.setString(2, "LegacyName");
                insert.executeUpdate();
                insert.setString(1, UUID.randomUUID().toString());
                insert.setString(2, "legacyname");
                insert.executeUpdate();
            }
        }
        assertThrows(SQLException.class, () -> VoidAuthAccountStore.sqlite(file, 1));
        try (var connection = DriverManager.getConnection(url); var sql = connection.createStatement();
                var rows = sql.executeQuery("SELECT COUNT(*) FROM accounts")) {
            assertTrue(rows.next());
            assertEquals(2, rows.getInt(1));
        }
    }
}
