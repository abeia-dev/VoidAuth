/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Six-digit, 30-second TOTP for password recovery; not a login factor. */
public final class VoidAuthTotp {
    private static final char[] BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".toCharArray();
    private VoidAuthTotp() { }

    public static byte[] generateSecret(SecureRandom random) {
        byte[] secret = new byte[20];
        random.nextBytes(secret);
        return secret;
    }

    public static String encodeSecret(byte[] secret) {
        if (secret == null || secret.length != 20) throw new IllegalArgumentException("Invalid TOTP secret");
        StringBuilder encoded = new StringBuilder(32);
        int bits = 0, buffer = 0;
        for (byte value : secret) {
            buffer = (buffer << 8) | (value & 255);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                encoded.append(BASE32[(buffer >>> bits) & 31]);
            }
        }
        return encoded.toString();
    }

    public static byte[] decodeSecret(String encoded) {
        if (encoded == null || encoded.length() != 32) throw new IllegalArgumentException("Invalid TOTP secret");
        byte[] secret = new byte[20];
        int bits = 0, buffer = 0, index = 0;
        for (int i = 0; i < encoded.length(); i++) {
            int value = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(encoded.charAt(i));
            if (value < 0) throw new IllegalArgumentException("Invalid TOTP secret");
            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                secret[index++] = (byte) (buffer >>> bits);
            }
        }
        return secret;
    }

    public static String code(byte[] secret, long epochSeconds) {
        return codeForCounter(secret, Math.floorDiv(epochSeconds, 30));
    }

    /** Returns the matched counter or -1; lastCounter prevents reuse. */
    public static long matchCounter(byte[] secret, char[] submitted, long epochSeconds, long lastCounter) {
        if (submitted == null || submitted.length != 6) return -1;
        for (char digit : submitted) if (digit < '0' || digit > '9') return -1;
        long current = Math.floorDiv(epochSeconds, 30);
        long matched = -1;
        for (long counter = Math.max(0, current - 1); counter <= current + 1; counter++) {
            if (counter <= lastCounter) continue;
            String expected = codeForCounter(secret, counter);
            int difference = 0;
            for (int i = 0; i < 6; i++) difference |= expected.charAt(i) ^ submitted[i];
            if (difference == 0) matched = counter;
        }
        return matched;
    }

    private static String codeForCounter(byte[] secret, long counter) {
        if (secret == null || secret.length != 20 || counter < 0) throw new IllegalArgumentException("Invalid TOTP input");
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(secret, "HmacSHA1"));
            byte[] digest = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array());
            int offset = digest[digest.length - 1] & 15;
            int value = ((digest[offset] & 127) << 24) | ((digest[offset + 1] & 255) << 16)
                    | ((digest[offset + 2] & 255) << 8) | (digest[offset + 3] & 255);
            return String.format(java.util.Locale.ROOT, "%06d", value % 1_000_000);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("TOTP calculation unavailable", ex);
        }
    }
}
