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

final class VoidAuthAdminPasswordTest {
    @TempDir Path directory;

    @Test void administrativePasswordReplacesTheOldOneAndRevokesAutomaticLogin() throws Exception {
        UUID uuid = UUID.randomUUID();
        var clock = Clock.systemUTC();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("admin-pass.db"), 1)) {
            var auth = new VoidAuthAuthService(accounts, new VoidAuthPasswordStorage(8192, 1, 1), clock);
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "AdminTarget",
                    "first-password".toCharArray(), "first-password".toCharArray(),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE));
            assertTrue(accounts.rememberTrust(uuid, "a".repeat(64), "b".repeat(64),
                    clock.millis() + 60000));
            assertTrue(accounts.trust(uuid).isPresent());

            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD,
                    auth.adminSetPassword(uuid, "short".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD,
                    auth.adminSetPassword(uuid, "AdminTarget".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD,
                    auth.adminSetPassword(uuid, "first-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.login(uuid, "first-password".toCharArray()));

            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.adminSetPassword(uuid, "second-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD,
                    auth.login(uuid, "first-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.login(uuid, "second-password".toCharArray()));
            assertTrue(accounts.trust(uuid).isEmpty(), "the automatic login grant must not survive a password set");
        }
    }

    @Test void administrativePasswordNeedsAnExistingAccountAndCanFinishAResetRegistration() throws Exception {
        UUID uuid = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("admin-register.db"), 1)) {
            var auth = new VoidAuthAuthService(accounts, new VoidAuthPasswordStorage(8192, 1, 1),
                    Clock.systemUTC());
            assertEquals(VoidAuthAuthService.Result.NOT_REGISTERED,
                    auth.adminSetPassword(UUID.randomUUID(), "unused-password".toCharArray()));

            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "ResetTarget",
                    "original-password".toCharArray(), "original-password".toCharArray(),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE));
            assertTrue(accounts.resetRegistration(uuid));
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.adminSetPassword(uuid, "restored-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.login(uuid, "restored-password".toCharArray()));
            assertEquals(uuid, accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE,
                    uuid).orElseThrow());
        }
    }
}
