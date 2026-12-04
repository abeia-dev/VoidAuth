/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import dev.voidauth.api.VoidAuthApi;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

final class VoidAuthApiTest {
    @TempDir Path directory;

    @Test void returnsPublicAccountAndCurrentSessionState() throws Exception {
        UUID uuid = UUID.randomUUID();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("api.db"), 1)) {
            store.insert(new VoidAuthAccount(uuid, "Player", "private-hash", 123L));
            var sessions = new VoidAuthSessionStore(Clock.systemUTC(), Duration.ofMinutes(5));
            var api = new VoidAuthApi(store, sessions);
            assertEquals("Player", api.getAccount(uuid).orElseThrow().name());
            assertFalse(api.getAccount(uuid).orElseThrow().toString().contains("private-hash"));
            assertTrue(api.getAccount(UUID.randomUUID()).isEmpty());
            assertFalse(api.isAuthenticated(uuid));
            sessions.begin(uuid, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_PREMIUM);
            sessions.authenticate(uuid, "192.0.2.1");
            assertTrue(api.isAuthenticated(uuid));
            sessions.disconnect(uuid);
            assertFalse(api.isAuthenticated(uuid));
        }
    }
}
