/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.time.*;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class VoidAuthRateLimiterCleanupTest {
    @Test void preservesActiveCooldownAfterWindowEnds() {
        var now = new AtomicReference<>(Instant.parse("2026-11-28T00:00:00Z"));
        Clock clock = new Clock() {
            public ZoneId getZone() { return ZoneOffset.UTC; }
            public Clock withZone(ZoneId zone) { return this; }
            public Instant instant() { return now.get(); }
        };
        var limiter = new VoidAuthRateLimiter(clock, Duration.ofSeconds(10), Duration.ofSeconds(30), 1);
        limiter.failure("Player", "192.0.2.1");
        now.set(now.get().plusSeconds(10));
        assertEquals(0, limiter.cleanup());
        assertEquals(Duration.ofSeconds(20), limiter.retryAfter("Player", "192.0.2.1"));
        limiter.failure("Player", "192.0.2.1");
        assertEquals(Duration.ofSeconds(60), limiter.retryAfter("Player", "192.0.2.1"));
        now.set(now.get().plusSeconds(60));
        assertEquals(2, limiter.cleanup());
        assertEquals(0, limiter.cleanup());
        assertTrue(limiter.retryAfter("Player", "192.0.2.1").isZero());
    }
}
