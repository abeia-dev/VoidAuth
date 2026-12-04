/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.util.UUID;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class VoidAuthConnectionLimiterTest {
    @Test void countsEachConnectionOnceAndReleasesOnlyItsOwnSlot() {
        var limiter = new VoidAuthConnectionLimiter(1);
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        assertTrue(limiter.acquire(first, "192.0.2.1"));
        assertTrue(limiter.acquire(first, "192.0.2.1"));
        assertFalse(limiter.acquire(second, "192.0.2.1"));
        limiter.release(second);
        assertFalse(limiter.acquire(second, "192.0.2.1"));
        assertTrue(limiter.acquire(second, "192.0.2.2"));
        limiter.release(first);
        limiter.release(first);
        assertTrue(limiter.acquire(UUID.randomUUID(), "192.0.2.1"));
    }
}
