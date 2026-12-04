/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthPremiumAutoTest {
    @TempDir Path directory;

    @Test void automaticPremiumLoginNeedsAnExplicitLinkedOptIn() throws Exception {
        Path file = directory.resolve("premium-auto.db");
        UUID account = UUID.randomUUID();
        UUID premium = UUID.randomUUID();
        UUID other = UUID.randomUUID();
        try (var store = VoidAuthAccountStore.sqlite(file, 1)) {
            assertTrue(store.insert(new VoidAuthAccount(account, "OwnedName", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, account));
            assertFalse(store.premiumAutoEnabled(account));
            assertFalse(store.enablePremiumAuto(account, premium));
            assertTrue(store.bindVerifiedIdentity(account, VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium));
            assertFalse(store.enablePremiumAuto(other, premium));
            assertFalse(store.premiumAutoEnabled(account));
            assertTrue(store.enablePremiumAuto(account, premium));
            assertTrue(store.premiumAutoEnabled(account));
        }
        try (var reopened = VoidAuthAccountStore.sqlite(file, 1)) {
            assertTrue(reopened.premiumAutoEnabled(account));
            assertTrue(reopened.delete(account, "hash"));
            assertFalse(reopened.premiumAutoEnabled(account));
        }
    }
}
