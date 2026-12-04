/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.time.Clock;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class VoidAuthRateLimiterNameTest {
    @Test void caseChangesCannotBypassAccountLimit() {
        var limiter = new VoidAuthRateLimiter(Clock.systemUTC(), Duration.ofMinutes(5), Duration.ofSeconds(30), 2);
        limiter.failure("Player", "192.0.2.1");
        limiter.failure("PLAYER", "192.0.2.2");
        assertFalse(limiter.retryAfter("player", "192.0.2.3").isZero());
        assertEquals(1, limiter.status().trackedNames());
        limiter.success("pLaYeR", "192.0.2.3");
        assertTrue(limiter.retryAfter("PLAYER", "192.0.2.3").isZero());
        assertEquals(0, limiter.status().trackedNames());
    }
}
