/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Test;

final class VoidAuthSessionStoreTest {
    @Test void bindsAuthenticationToConnectionAndExpires() {
        Instant start = Instant.parse("2026-11-28T00:00:00Z");
        UUID uuid = UUID.randomUUID();
        var sessions = new VoidAuthSessionStore(Clock.fixed(start, ZoneOffset.UTC), Duration.ofMinutes(5));
        sessions.begin(uuid, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
        assertFalse(sessions.isAuthenticated(uuid));
        assertFalse(sessions.authenticate(uuid, "198.51.100.2"));
        assertTrue(sessions.authenticate(uuid, "192.0.2.1"));
        assertTrue(sessions.isAuthenticated(uuid));
        sessions.disconnect(uuid);
        assertFalse(sessions.isAuthenticated(uuid));
        var later = new VoidAuthSessionStore(Clock.fixed(start.plusSeconds(301), ZoneOffset.UTC), Duration.ofMinutes(5));
        later.begin(uuid, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
        assertFalse(later.isAuthenticated(uuid));
    }
}
