/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.junit.jupiter.api.Test;

final class VoidAuthServerIdHashTest {
    @Test void matchesMinecraftSignedSha1Vectors() throws Exception {
        assertEquals("4ed1f46bbe04bc756bcb17c0c7ce3e4632f06a48", hash("Notch"));
        assertEquals("-7c9d5b0044c130109a5d7b5fb5c317c02b4e28c1", hash("jeb_"));
        assertEquals("88e16a1019277b15d58faf0541e11910eb756f6", hash("simon"));
    }

    private static String hash(String value) throws Exception {
        return VoidAuthServerIdHash.signedHex(MessageDigest.getInstance("SHA-1")
                .digest(value.getBytes(StandardCharsets.ISO_8859_1)));
    }
}
