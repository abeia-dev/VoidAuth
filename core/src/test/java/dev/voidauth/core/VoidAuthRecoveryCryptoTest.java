/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;
import org.junit.jupiter.api.Test;

final class VoidAuthRecoveryCryptoTest {
    @Test void encryptsWithFreshNonceAndAccountBinding() throws Exception {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        var crypto = new VoidAuthRecoveryCrypto(key, new SecureRandom());
        UUID account = UUID.randomUUID();
        byte[] secret = new byte[20];
        Arrays.fill(secret, (byte) 7);
        byte[] first = crypto.encrypt(account, secret);
        byte[] second = crypto.encrypt(account, secret);
        assertEquals(48, first.length);
        assertFalse(Arrays.equals(first, second));
        assertArrayEquals(secret, crypto.decrypt(account, first));
        assertThrows(Exception.class, () -> crypto.decrypt(UUID.randomUUID(), first));
        first[20] ^= 1;
        assertThrows(Exception.class, () -> crypto.decrypt(account, first));
    }
}
