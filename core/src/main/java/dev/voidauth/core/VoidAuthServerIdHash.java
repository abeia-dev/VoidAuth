/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.Objects;

/** Minecraft's signed, two's-complement SHA-1 server identifier. */
public final class VoidAuthServerIdHash {
    private VoidAuthServerIdHash() { }

    public static String compute(String serverId, byte[] sharedSecret, PublicKey publicKey) {
        Objects.requireNonNull(serverId, "serverId");
        Objects.requireNonNull(sharedSecret, "sharedSecret");
        Objects.requireNonNull(publicKey, "publicKey");
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(serverId.getBytes(StandardCharsets.ISO_8859_1));
            sha1.update(sharedSecret);
            sha1.update(publicKey.getEncoded());
            return signedHex(sha1.digest());
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-1 is unavailable", ex);
        }
    }

    static String signedHex(byte[] digest) {
        return new BigInteger(digest).toString(16);
    }
}
