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

final class VoidAuthPremiumAccountServiceTest {
    @TempDir Path directory;

    @Test void verifiedFirstJoinCreatesAccountAndRejoinsAutomatically() throws Exception {
        UUID original = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("original.db"), 1)) {
            var service = new VoidAuthPremiumAccountService(accounts, Clock.systemUTC());
            assertEquals(new VoidAuthPremiumAccountService.Resolution(original, true),
                    service.resolve(original, "OriginalUser"));
            assertEquals(new VoidAuthPremiumAccountService.Resolution(original, true),
                    service.resolve(original, "OriginalUser"));
            var account = accounts.find(original).orElseThrow();
            assertFalse(new VoidAuthPasswordStorage().verify("guessed-password".toCharArray(),
                    account.passwordHash()));
        }
    }

    @Test void existingOfflineAccountRequiresPasswordBeforeLinking() throws Exception {
        UUID offline = UUID.randomUUID();
        UUID original = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("upgrade.db"), 1)) {
            assertTrue(accounts.insert(new VoidAuthAccount(offline, "BoughtGame", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline));
            var service = new VoidAuthPremiumAccountService(accounts, Clock.systemUTC());
            assertEquals(new VoidAuthPremiumAccountService.Resolution(offline, false),
                    service.resolve(original, "BoughtGame"));
            assertTrue(accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM,
                    original).isEmpty());
            assertTrue(accounts.bindVerifiedIdentity(offline,
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, original));
            assertEquals(new VoidAuthPremiumAccountService.Resolution(offline, true),
                    service.resolve(original, "BoughtGame"));
        }
    }
}
