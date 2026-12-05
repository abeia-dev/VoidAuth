package dev.voidauth.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Verifies traditional Unix {@code crypt(3)} password hashes: {@code $1$} (MD5-crypt), {@code $5$}
 * (SHA-256-crypt) and {@code $6$} (SHA-512-crypt).
 *
 * <p>This is an original implementation written from the public algorithm specifications:
 * Ulrich Drepper's SHA-crypt specification (people.redhat.com/drepper/SHA-crypt.txt, public domain)
 * and Poul-Henning Kamp's MD5-crypt as used by glibc/FreeBSD libcrypt. It is validated against the
 * published test vectors of FreeBSD {@code lib/libcrypt/crypt-sha512.c} (SHA-crypt) and the
 * John the Ripper MD5-crypt vectors {@code $1$saltstring$} / "ala" and {@code $1$saltstri$} / "john".
 * VoidAuth only verifies these hashes during migration; it never generates them.</p>
 */
final class VoidAuthShaCrypt {
    private static final char[] B64 =
            "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz".toCharArray();
    private static final long ROUNDS_DEFAULT = 5000;
    private static final long ROUNDS_MIN = 1000;
    private static final long ROUNDS_MAX = 999_999_999L;

    /** Output ordering of the final digest for each supported scheme (indices into the digest). */
    private static final int[][] MD5_GROUPS = {
            {0, 6, 12}, {1, 7, 13}, {2, 8, 14}, {3, 9, 15}, {4, 10, 5}};
    private static final int[][] SHA256_GROUPS = {
            {0, 10, 20}, {21, 1, 11}, {12, 22, 2}, {3, 13, 23}, {24, 4, 14}, {15, 25, 5},
            {6, 16, 26}, {27, 7, 17}, {18, 28, 8}, {9, 19, 29}};
    private static final int[][] SHA512_GROUPS = {
            {0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4}, {47, 5, 26},
            {6, 27, 48}, {28, 49, 7}, {50, 8, 29}, {9, 30, 51}, {31, 52, 10}, {53, 11, 32},
            {12, 33, 54}, {34, 55, 13}, {56, 14, 35}, {15, 36, 57}, {37, 58, 16}, {59, 17, 38},
            {18, 39, 60}, {40, 61, 19}, {62, 20, 41}};

    private VoidAuthShaCrypt() { }

    /** Recognizes {@code $1$}/{@code $5$}/{@code $6$} modular crypt strings. */
    static boolean isCrypt(String value) {
        return value != null && value.length() >= 4 && value.charAt(0) == '$'
                && (value.charAt(1) == '1' || value.charAt(1) == '5' || value.charAt(1) == '6')
                && value.charAt(2) == '$';
    }

    /** Constant-time verification of {@code password} against a stored modular crypt string. */
    static boolean verify(char[] password, String stored) {
        if (password == null || password.length == 0 || stored == null) return false;
        try {
            Parsed parsed = parse(stored);
            if (parsed == null) return false;
            byte[] key = utf8(password);
            byte[] computed = crypt(key, parsed);
            String encoded = encodeHashPart(parsed, computed);
            String storedHash = stored.substring(stored.lastIndexOf('$') + 1);
            if (storedHash.isEmpty() || storedHash.length() != encoded.length()) return false;
            return MessageDigest.isEqual(encoded.getBytes(StandardCharsets.US_ASCII),
                    storedHash.getBytes(StandardCharsets.US_ASCII));
        } catch (Exception ex) {
            return false;
        }
    }

    private record Parsed(int id, String algorithm, String salt, long rounds) { }

    private static Parsed parse(String stored) {
        if (!isCrypt(stored)) return null;
        int id = stored.charAt(1) - '0';
        String algorithm = switch (id) {
            case 1 -> "MD5";
            case 5 -> "SHA-256";
            case 6 -> "SHA-512";
            default -> null;
        };
        if (algorithm == null) return null;
        String rest = stored.substring(3);
        long rounds = ROUNDS_DEFAULT;
        if (rest.startsWith("rounds=")) {
            int end = rest.indexOf('$');
            if (end < 0) return null;
            long value;
            try {
                value = Long.parseLong(rest.substring(7, end));
            } catch (NumberFormatException ex) {
                return null;
            }
            if (value < 0) return null;
            rounds = Math.max(ROUNDS_MIN, Math.min(value, ROUNDS_MAX));
            rest = rest.substring(end + 1);
        }
        int dollar = rest.indexOf('$');
        if (dollar < 0 || dollar == rest.length() - 1) return null;
        String salt = rest.substring(0, dollar);
        int maxSalt = id == 1 ? 8 : 16;
        if (salt.length() > maxSalt) salt = salt.substring(0, maxSalt);
        if (salt.isEmpty()) return null;
        if (id == 1) rounds = 1000; // MD5-crypt has no rounds= parameter; it is fixed at 1000
        return new Parsed(id, algorithm, salt, rounds);
    }

    private static byte[] crypt(byte[] key, Parsed parsed) throws Exception {
        int digestLength = parsed.id() == 1 ? 16 : (parsed.id() == 5 ? 32 : 64);
        byte[] salt = parsed.salt().getBytes(StandardCharsets.US_ASCII);

        // Digest A: key, then (for MD5-crypt only) the "$1$" magic, then the salt.
        MessageDigest a = MessageDigest.getInstance(parsed.algorithm());
        a.update(key);
        if (parsed.id() == 1) a.update("$1$".getBytes(StandardCharsets.US_ASCII));
        a.update(salt);

        // Digest B: key + salt + key.
        MessageDigest b = MessageDigest.getInstance(parsed.algorithm());
        b.update(key);
        b.update(salt);
        b.update(key);
        byte[] digestB = b.digest();

        int cnt = key.length;
        while (cnt > digestLength) {
            a.update(digestB);
            cnt -= digestLength;
        }
        a.update(digestB, 0, cnt);

        // Bits of the key length. SHA-crypt adds digest B / the key as whole byte sequences.
        // MD5-crypt (FreeBSD crypt-md5.c) zeroes the digest first, so odd steps add a single
        // NUL byte and even steps add the first byte of the raw password.
        for (cnt = key.length; cnt > 0; cnt >>= 1) {
            if (parsed.id() == 1) {
                if ((cnt & 1) != 0) a.update((byte) 0);
                else a.update(key[0]);
            } else if ((cnt & 1) != 0) {
                a.update(digestB);
            } else {
                a.update(key);
            }
        }
        byte[] digestA = a.digest();

        // Byte sequence P derived from the password.
        MessageDigest dp = MessageDigest.getInstance(parsed.algorithm());
        for (int i = 0; i < key.length; i++) dp.update(key);
        byte[] digestDp = dp.digest();
        byte[] p = new byte[key.length];
        int offset = 0;
        for (cnt = key.length; cnt >= digestLength; cnt -= digestLength) {
            System.arraycopy(digestDp, 0, p, offset, digestLength);
            offset += digestLength;
        }
        System.arraycopy(digestDp, 0, p, offset, cnt);

        // Byte sequence S derived from the salt.
        MessageDigest ds = MessageDigest.getInstance(parsed.algorithm());
        // glibc's MD5-crypt computes the S digest while its context still holds digest B
        // (digest A is only finalized after P/S), so the repeat count reads B's first byte.
        // The SHA-crypt spec finalizes A first, so it reads A's first byte.
        byte[] countSource = parsed.id() == 1 ? digestB : digestA;
        for (int i = 0; i < 16 + (countSource[0] & 0xff); i++) ds.update(salt);
        byte[] digestDs = ds.digest();
        byte[] s = new byte[salt.length];
        offset = 0;
        for (cnt = salt.length; cnt >= digestLength; cnt -= digestLength) {
            System.arraycopy(digestDs, 0, s, offset, digestLength);
            offset += digestLength;
        }
        System.arraycopy(digestDs, 0, s, offset, cnt);

        // The SHA-crypt family mixes the derived P/S byte sequences into every round;
        // MD5-crypt rounds use the raw password and salt (FreeBSD crypt-md5.c).
        byte[] roundKey = parsed.id() == 1 ? key : p;
        byte[] roundSalt = parsed.id() == 1 ? salt : s;
        byte[] current = digestA;
        for (long round = 0; round < parsed.rounds(); round++) {
            MessageDigest c = MessageDigest.getInstance(parsed.algorithm());
            if ((round & 1) != 0) c.update(roundKey); else c.update(current);
            if (round % 3 != 0) c.update(roundSalt);
            if (round % 7 != 0) c.update(roundKey);
            if ((round & 1) != 0) c.update(current); else c.update(roundKey);
            current = c.digest();
        }
        return current;
    }

    private static String encodeHashPart(Parsed parsed, byte[] digest) {
        StringBuilder out = new StringBuilder(96);
        int[][] groups;
        int lastValue;
        int lastChars;
        switch (parsed.id()) {
            case 1 -> {
                groups = MD5_GROUPS;
                lastValue = digest[11] & 0xff;
                lastChars = 2;
            }
            case 5 -> {
                groups = SHA256_GROUPS;
                lastValue = ((digest[31] & 0xff) << 8) | (digest[30] & 0xff);
                lastChars = 3;
            }
            default -> {
                groups = SHA512_GROUPS;
                lastValue = digest[63] & 0xff;
                lastChars = 2;
            }
        }
        for (int[] group : groups) {
            int word = ((digest[group[0]] & 0xff) << 16) | ((digest[group[1]] & 0xff) << 8)
                    | (digest[group[2]] & 0xff);
            for (int i = 0; i < 4; i++) {
                out.append(B64[word & 0x3f]);
                word >>>= 6;
            }
        }
        int word = lastValue;
        for (int i = 0; i < lastChars; i++) {
            out.append(B64[word & 0x3f]);
            word >>>= 6;
        }
        return out.toString();
    }

    private static byte[] utf8(char[] password) {
        return new String(password).getBytes(StandardCharsets.UTF_8);
    }
}
