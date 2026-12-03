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

final class VoidAuthAdminRegistrationResetTest {
    @TempDir Path directory;

    @Test void resetRequiresNewRegistrationAndKeepsOfflineIdentity() throws Exception {
        UUID uuid = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("reset.db"), 1)) {
            var auth = new VoidAuthAuthService(accounts, new VoidAuthPasswordStorage(8192, 1, 1),
                    Clock.systemUTC());
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "ResetPlayer",
                    "old-secret".toCharArray(), "old-secret".toCharArray(),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE));
            assertTrue(accounts.resetRegistration(uuid));
            assertEquals(VoidAuthAccountStore.UNREGISTERED_HASH, accounts.find(uuid).orElseThrow().passwordHash());
            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD,
                    auth.login(uuid, "old-secret".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "ResetPlayer",
                    "new-secret".toCharArray(), "new-secret".toCharArray(),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.login(uuid, "new-secret".toCharArray()));
            assertEquals(uuid, accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE,
                    uuid).orElseThrow());
        }
    }
}
