/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.time.*;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class VoidAuthSessionExpiryTest {
    @Test void expiresUnauthenticatedSessionExactlyAtDeadline() {
        var now = new AtomicReference<>(Instant.parse("2026-11-28T00:00:00Z"));
        Clock clock = new Clock() {
            public ZoneId getZone() { return ZoneOffset.UTC; }
            public Clock withZone(ZoneId zone) { return this; }
            public Instant instant() { return now.get(); }
        };
        var store = new VoidAuthSessionStore(clock, Duration.ofSeconds(30));
        UUID id = UUID.randomUUID();
        assertFalse(store.isExpired(id));
        store.begin(id, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_PREMIUM);
        now.set(now.get().plusSeconds(30));
        assertTrue(store.isExpired(id));
        assertFalse(store.isAuthenticated(id));
        assertFalse(store.authenticate(id, "192.0.2.1"));
        store.disconnect(id);
        assertFalse(store.isExpired(id));
    }

    @Test void authenticatedSessionLastsUntilDisconnect() {
        var now = new AtomicReference<>(Instant.parse("2026-11-28T00:00:00Z"));
        Clock clock = new Clock() {
            public ZoneId getZone() { return ZoneOffset.UTC; }
            public Clock withZone(ZoneId zone) { return this; }
            public Instant instant() { return now.get(); }
        };
        var store = new VoidAuthSessionStore(clock, Duration.ofSeconds(30));
        UUID id = UUID.randomUUID();
        store.begin(id, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_PREMIUM);
        assertTrue(store.authenticate(id, "192.0.2.1"));
        now.set(now.get().plusSeconds(3600));
        assertTrue(store.isAuthenticated(id));
        assertFalse(store.isExpired(id));
        store.disconnect(id);
        assertFalse(store.isAuthenticated(id));
    }
}
