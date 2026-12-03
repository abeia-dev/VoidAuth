/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthStorageConfigTest {
    @TempDir Path directory;

    @Test void firstBootCreatesLocalConfigAndAccountFile() throws Exception {
        var config = VoidAuthStorageConfig.load(directory);
        assertEquals(VoidAuthStorageConfig.Mode.LOCAL, config.mode());
        assertTrue(Files.isRegularFile(directory.resolve("config.yml")));
        try (var store = config.open(directory, Map.of())) {
            var auth = new VoidAuthAuthService(store, new VoidAuthPasswordStorage(8192, 1, 1), Clock.systemUTC());
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.register(UUID.randomUUID(), "LocalUser", "strong-password".toCharArray(), "strong-password".toCharArray()));
        }
        assertTrue(Files.isRegularFile(directory.resolve("accounts.db")));
    }

    @Test void selectsMysqlWithoutConnectingUntilOpened() throws Exception {
        Files.writeString(directory.resolve("config.yml"), "storage:\n  mode: MYSQL\n  mysql:\n    host: db.example.org\n    port: 3306\n    database: voidauth\n    username: auth\n    password-env: TEST_DB_PASSWORD\n    pool-size: 4\n");
        var config = VoidAuthStorageConfig.load(directory);
        assertEquals(VoidAuthStorageConfig.Mode.MYSQL, config.mode());
        assertEquals(4, config.poolSize());
        assertThrows(java.sql.SQLException.class, () -> config.open(directory, Map.of()));
        assertFalse(Files.exists(directory.resolve("accounts.db")));
    }
}
