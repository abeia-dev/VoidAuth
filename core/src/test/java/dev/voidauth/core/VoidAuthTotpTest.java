/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import org.junit.jupiter.api.Test;

final class VoidAuthTotpTest {
    private static final byte[] RFC_SECRET = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    @Test void followsRfc6238Sha1VectorAt59Seconds() {
        assertEquals("287082", VoidAuthTotp.code(RFC_SECRET, 59));
        assertEquals("081804", VoidAuthTotp.code(RFC_SECRET, 1111111109));
    }

    @Test void secretRoundTripAndInputValidation() {
        byte[] secret = VoidAuthTotp.generateSecret(new SecureRandom());
        assertEquals(20, secret.length);
        assertArrayEquals(secret, VoidAuthTotp.decodeSecret(VoidAuthTotp.encodeSecret(secret)));
        assertThrows(IllegalArgumentException.class, () -> VoidAuthTotp.decodeSecret("BAD!"));
    }

    @Test void acceptsClockSkewOnceAndRejectsReplay() {
        String code = VoidAuthTotp.code(RFC_SECRET, 59);
        long matched = VoidAuthTotp.matchCounter(RFC_SECRET, code.toCharArray(), 89, -1);
        assertEquals(1, matched);
        assertEquals(-1, VoidAuthTotp.matchCounter(RFC_SECRET, code.toCharArray(), 89, matched));
        assertEquals(-1, VoidAuthTotp.matchCounter(RFC_SECRET, code.toCharArray(), 150, -1));
        assertEquals(-1, VoidAuthTotp.matchCounter(RFC_SECRET, "abc123".toCharArray(), 59, -1));
    }
}
