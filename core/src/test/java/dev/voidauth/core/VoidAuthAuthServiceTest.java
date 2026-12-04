/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.time.Clock;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthAuthServiceTest {
    @TempDir Path directory;

    @Test void registrationPersistsAndLoginRehashes() throws Exception {
        UUID uuid = UUID.randomUUID();
        Path database = directory.resolve("accounts.db");
        try (VoidAuthAccountStore store = VoidAuthAccountStore.sqlite(database, 2)) {
            var service = new VoidAuthAuthService(store, new VoidAuthPasswordStorage(8192, 1, 1), Clock.systemUTC());
            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD,
                    service.register(uuid, "Player_1", "Player_1".toCharArray(), "Player_1".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    service.register(uuid, "Player_1", "strong-password".toCharArray(), "strong-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.ALREADY_REGISTERED,
                    service.register(uuid, "Player_1", "strong-password".toCharArray(), "strong-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD, service.login(uuid, "wrong".toCharArray()));
            String oldHash = store.find(uuid).orElseThrow().passwordHash();
            var upgraded = new VoidAuthAuthService(store, new VoidAuthPasswordStorage(8192, 2, 1), Clock.systemUTC());
            assertEquals(VoidAuthAuthService.Result.SUCCESS, upgraded.login(uuid, "strong-password".toCharArray()));
            assertNotEquals(oldHash, store.find(uuid).orElseThrow().passwordHash());
        }
        try (VoidAuthAccountStore reopened = VoidAuthAccountStore.sqlite(database, 2)) {
            assertTrue(reopened.find(uuid).isPresent());
        }
    }

    @Test void changingAndRemovingAccountRequiresCurrentPassword() throws Exception {
        UUID uuid = UUID.randomUUID();
        try (VoidAuthAccountStore store = VoidAuthAccountStore.sqlite(directory.resolve("change.db"), 1)) {
            var service = new VoidAuthAuthService(store, new VoidAuthPasswordStorage(8192, 1, 1), Clock.systemUTC());
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    service.register(uuid, "Player_2", "first-password".toCharArray(), "first-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD,
                    service.changePassword(uuid, "wrong".toCharArray(), "second-password".toCharArray(), "second-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    service.changePassword(uuid, "first-password".toCharArray(), "second-password".toCharArray(), "second-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD, service.login(uuid, "first-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, service.login(uuid, "second-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD,
                    service.unregister(uuid, "wrong".toCharArray(), "wrong".toCharArray()));
            assertTrue(store.find(uuid).isPresent());
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    service.unregister(uuid, "second-password".toCharArray(), "second-password".toCharArray()));
            assertTrue(store.find(uuid).isEmpty());
        }
    }
}
