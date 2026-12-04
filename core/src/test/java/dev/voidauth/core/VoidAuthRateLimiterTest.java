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
import org.junit.jupiter.api.Test;

final class VoidAuthRateLimiterTest {
    @Test void limitsNameAndAddressIndependently() {
        Clock clock = Clock.fixed(Instant.parse("2026-11-28T00:00:00Z"), ZoneOffset.UTC);
        var limiter = new VoidAuthRateLimiter(clock, Duration.ofMinutes(5), Duration.ofSeconds(10), 2);
        limiter.failure("alice", "192.0.2.1");
        assertTrue(limiter.retryAfter("alice", "192.0.2.1").isZero());
        limiter.failure("alice", "192.0.2.1");
        assertEquals(Duration.ofSeconds(10), limiter.retryAfter("alice", "198.51.100.2"));
        assertEquals(Duration.ofSeconds(10), limiter.retryAfter("bob", "192.0.2.1"));
        assertTrue(limiter.retryAfter("bob", "198.51.100.2").isZero());
        limiter.success("alice", "192.0.2.1");
        assertTrue(limiter.retryAfter("alice", "192.0.2.1").isZero());
    }
}
