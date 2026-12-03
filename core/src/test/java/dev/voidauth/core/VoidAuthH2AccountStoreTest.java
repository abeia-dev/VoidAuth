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

final class VoidAuthH2AccountStoreTest {
    @TempDir Path directory;

    @Test void migratesAndPreservesAccountsAcrossReopen() throws Exception {
        UUID uuid = UUID.randomUUID();
        String url = "jdbc:h2:" + directory.resolve("accounts").toAbsolutePath();
        try (VoidAuthAccountStore store = new VoidAuthAccountStore(url, "sa", "", 3)) {
            var auth = new VoidAuthAuthService(store, new VoidAuthPasswordStorage(8192, 1, 1), Clock.systemUTC());
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.register(uuid, "H2Player", "strong-password".toCharArray(), "strong-password".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.login(uuid, "strong-password".toCharArray()));
        }
        try (VoidAuthAccountStore reopened = new VoidAuthAccountStore(url, "sa", "", 3)) {
            assertEquals("H2Player", reopened.find(uuid).orElseThrow().name());
        }
    }
}
