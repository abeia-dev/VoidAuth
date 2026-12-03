/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthDuplicateIpTest {
    @TempDir Path directory;

    @Test void findsAccountsByLastAuthenticatedIpWithoutStoringPlainAddress() throws Exception {
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("ips.db"), 1)) {
            var sessions = new VoidAuthSessionStore(Clock.systemUTC(), Duration.ofMinutes(5));
            var service = new VoidAuthAutoLoginService(accounts, sessions, Clock.systemUTC(), new byte[32]);
            UUID first = UUID.randomUUID();
            UUID second = UUID.randomUUID();
            UUID third = UUID.randomUUID();
            for (var entry : List.of(new VoidAuthAccount(first, "FirstIp", "hash", 1),
                    new VoidAuthAccount(second, "SecondIp", "hash", 1),
                    new VoidAuthAccount(third, "ThirdIp", "hash", 1)))
                assertTrue(accounts.insert(entry, VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE,
                        entry.uuid()));
            sessions.begin(first, "192.0.2.10", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            sessions.begin(second, "192.0.2.10", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            sessions.begin(third, "192.0.2.11", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertFalse(service.recordLoginIp(first, "192.0.2.10"));
            for (UUID uuid : List.of(first, second)) {
                assertTrue(sessions.authenticate(uuid, "192.0.2.10"));
                assertTrue(service.recordLoginIp(uuid, "192.0.2.10"));
            }
            assertTrue(sessions.authenticate(third, "192.0.2.11"));
            assertTrue(service.recordLoginIp(third, "192.0.2.11"));
            assertEquals(List.of("FirstIp", "SecondIp"), service.namesByIp("192.0.2.10"));
            assertEquals(List.of("ThirdIp"), service.namesByIp("192.0.2.11"));
            assertTrue(accounts.delete(first, "hash"));
            assertEquals(List.of("SecondIp"), service.namesByIp("192.0.2.10"));
        }
    }
}
