package dev.voidauth.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * The standard {@link VoidAuthCredentialVerifier}: one implementation per
 * {@link VoidAuthHashFormat}, each with explicit, bounded cost limits so a hostile or corrupt
 * source row cannot trigger unbounded CPU or memory use during verification.
 *
 * <p>Every method fails closed: malformed input, unsupported variants and exceeded limits return
 * {@code false}. Encodings are interpreted per format (Base64 for {@code PBKDF2BASE64}/Django,
 * hex for AuthMe {@code $pbkdf2-sha256$}, raw bytes for Django salts) instead of trying every
 * decoding of the same string.</p>
 */
public final class VoidAuthCredentialVerifiers {

    /** Upper bound for PBKDF2 iteration counts accepted from foreign sources. */
    public static final int MAX_PBKDF2_ITERATIONS = 10_000_000;
    /** Upper bound for derived-key length in bytes. */
    public static final int MAX_DERIVED_BYTES = 128;
    /** Upper bound for salt length in bytes. */
    public static final int MAX_SALT_BYTES = 256;
    /** bcrypt cost factors above this are rejected before any work is done. */
    public static final int MAX_BCRYPT_COST = 31;
    /** crypt(3) rounds above this are rejected before any work is done. */
    public static final long MAX_CRYPT_ROUNDS = 10_000_000L;
    /** Argon2 memory (KiB) upper bound accepted from foreign PHC strings. */
    public static final int MAX_ARGON2_MEMORY_KIB = 65_536;
    public static final int MAX_ARGON2_ITERATIONS = 10;
    public static final int MAX_ARGON2_PARALLELISM = 8;
    public static final int MIN_ARGON2_SALT_BYTES = 8;
    public static final int MAX_ARGON2_SALT_BYTES = 64;
    public static final int MIN_ARGON2_HASH_BYTES = 16;
    public static final int MAX_ARGON2_HASH_BYTES = 128;
    /** Maximum accepted password length in chars (matches VoidAuthPasswordStorage). */
    public static final int MAX_PASSWORD_CHARS = 1024;

    private static final VoidAuthCredentialVerifier STANDARD = new Standard();

    private VoidAuthCredentialVerifiers() { }

    /** The shared, thread-safe standard verifier. */
    public static VoidAuthCredentialVerifier standard() {
        return STANDARD;
    }

    /** Detects and verifies in one call; false for anything not positively matched. */
    public static boolean verify(char[] password, String rawStoredValue) {
        if (rawStoredValue == null) return false;
        return STANDARD.verify(password, VoidAuthHashFormat.detect(rawStoredValue));
    }

    private static final class Standard implements VoidAuthCredentialVerifier {

        @Override
        public boolean supports(VoidAuthHashFormat format) {
            return format != null && format.verifiable();
        }

        @Override
        public boolean verify(char[] password, VoidAuthHashFormat.Detection detection) {
            if (password == null || password.length == 0 || password.length > MAX_PASSWORD_CHARS
                    || detection == null) {
                return false;
            }
            try {
                return switch (detection.format()) {
                    case ARGON2ID -> verifyArgon2id(password, detection.payload());
                    case BCRYPT, BCRYPT_X -> verifyBcrypt(password, detection.payload());
                    case PBKDF2_BASE64 -> verifyPbkdf2(password, detection.payload(), "SHA-256", true, false);
                    case PBKDF2_AUTHME_SHA256 -> verifyAuthMePbkdf2(password, detection.payload(), "SHA-256");
                    case PBKDF2_AUTHME_SHA512 -> verifyAuthMePbkdf2(password, detection.payload(), "SHA-512");
                    case PBKDF2_AUTHME_SHA1 -> verifyAuthMePbkdf2(password, detection.payload(), "SHA-1");
                    case PBKDF2_DJANGO_SHA256 -> verifyPbkdf2(password, detection.payload(), "SHA-256", false, true);
                    case PBKDF2_DJANGO_SHA512 -> verifyPbkdf2(password, detection.payload(), "SHA-512", false, true);
                    case PBKDF2_DJANGO_SHA1 -> verifyPbkdf2(password, detection.payload(), "SHA-1", false, true);
                    case SHA256 -> verifyHexDigest(password, stripPrefix(detection.payload(), "$SHA256$"), "SHA-256", 64);
                    case SHA512 -> verifyHexDigest(password, stripPrefix(detection.payload(), "$SHA512$"), "SHA-512", 128);
                    case MD5 -> verifyHexDigest(password, stripPrefix(detection.payload(), "$MD5$"), "MD5", 32);
                    case AUTHME_SHA256 -> verifyAuthMeSha256(password, detection.payload());
                    case SHA_CRYPT -> verifyShaCrypt(password, detection.payload());
                    default -> false; // ARGON2I/D/OTHER, PLAINTEXT, UNKNOWN are never verified here
                };
            } catch (RuntimeException ex) {
                return false;
            }
        }
    }

    // ---------------------------------------------------------------- argon2id

    private static boolean verifyArgon2id(char[] password, String payload) {
        String[] parts = payload.split("\\$", -1);
        if (parts.length != 6 || !parts[0].isEmpty() || !parts[1].equals("argon2id")) return false;
        int version;
        if (parts[2].equals("v=19")) version = Argon2Parameters.ARGON2_VERSION_13;
        else if (parts[2].equals("v=16")) version = Argon2Parameters.ARGON2_VERSION_10;
        else return false;
        String[] settings = parts[3].split(",", -1);
        if (settings.length != 3 || !settings[0].startsWith("m=") || !settings[1].startsWith("t=")
                || !settings[2].startsWith("p=")) return false;
        int memory;
        int iterations;
        int parallelism;
        try {
            memory = Integer.parseInt(settings[0].substring(2));
            iterations = Integer.parseInt(settings[1].substring(2));
            parallelism = Integer.parseInt(settings[2].substring(2));
        } catch (NumberFormatException ex) {
            return false;
        }
        if (memory < 8 || memory > MAX_ARGON2_MEMORY_KIB
                || iterations < 1 || iterations > MAX_ARGON2_ITERATIONS
                || parallelism < 1 || parallelism > MAX_ARGON2_PARALLELISM) return false;
        byte[] salt = decodeBase64(parts[4]);
        byte[] expected = decodeBase64(parts[5]);
        if (salt == null || expected == null
                || salt.length < MIN_ARGON2_SALT_BYTES || salt.length > MAX_ARGON2_SALT_BYTES
                || expected.length < MIN_ARGON2_HASH_BYTES || expected.length > MAX_ARGON2_HASH_BYTES) return false;
        byte[] actual = new byte[expected.length];
        try {
            Argon2Parameters parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withVersion(version).withMemoryAsKB(memory).withIterations(iterations)
                    .withParallelism(parallelism).withSalt(salt).build();
            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(parameters);
            generator.generateBytes(utf8(password), actual);
            return MessageDigest.isEqual(actual, expected);
        } finally {
            java.util.Arrays.fill(actual, (byte) 0);
        }
    }

    // ---------------------------------------------------------------- bcrypt

    private static boolean verifyBcrypt(char[] password, String payload) {
        if (!payload.startsWith("$2")) return false;
        // $2b$/$2y$/$2x$ are normalized to $2a$; identical for the ASCII passwords these
        // variants were issued for. $2x$ marks a hash computed with the legacy 8-bit bug;
        // verification with the correct algorithm may fail for affected non-ASCII originals,
        // which must then use account recovery - never a silent accept.
        String normalized;
        if (payload.startsWith("$2a$")) normalized = payload;
        else if (payload.startsWith("$2b$") || payload.startsWith("$2y$") || payload.startsWith("$2x$")) {
            normalized = "$2a$" + payload.substring(4);
        } else if (payload.startsWith("$2$")) normalized = "$2a$" + payload.substring(3);
        else return false;
        if (normalized.length() < 7) return false;
        int cost;
        try {
            cost = Integer.parseInt(normalized.substring(4, 6));
        } catch (NumberFormatException ex) {
            return false;
        }
        if (cost < 4 || cost > MAX_BCRYPT_COST) return false;
        try {
            return OpenBSDBCrypt.checkPassword(normalized, password);
        } catch (RuntimeException ex) {
            return false;
        }
    }

    // ---------------------------------------------------------------- pbkdf2

    /** AuthMe {@code $pbkdf2-sha256$iter$salt$hash}: raw salt bytes, hex hash (Pbkdf2 class). */
    private static boolean verifyAuthMePbkdf2(char[] password, String payload, String prf) {
        String[] parts = payload.split("\\$", -1);
        // parts: ["", "pbkdf2-sha256"|"pbkdf2", iter, salt, hash]
        if (parts.length != 5 || !parts[0].isEmpty()) return false;
        String algorithm = parts[1].toLowerCase(Locale.ROOT);
        int iterations = parseIterations(parts[2]);
        if (iterations < 0) return false;
        String saltPart = parts[3];
        String hashPart = parts[4];
        if (saltPart.isEmpty() || hashPart.isEmpty()) return false;
        if (algorithm.equals("pbkdf2")) {
            // Bare "$pbkdf2$" (old AuthMe) does not declare the PRF or encoding; try the two
            // bounded combinations AuthMe has used (raw salt + hex hash, base64 + base64).
            if (verifyPbkdf2Combination(password, "SHA-256", iterations, saltPart.getBytes(StandardCharsets.UTF_8),
                    decodeHex(hashPart))) return true;
            byte[] saltB64 = decodeBase64(saltPart);
            byte[] hashB64 = decodeBase64(hashPart);
            return saltB64 != null && hashB64 != null
                    && verifyPbkdf2Combination(password, "SHA-256", iterations, saltB64, hashB64);
        }
        String expectedPrf = algorithm.equals("pbkdf2-sha512") ? "SHA-512"
                : algorithm.equals("pbkdf2-sha1") ? "SHA-1" : "SHA-256";
        if (!expectedPrf.equals(prf)) return false;
        // Legacy $pbkdf2-<alg>$ writers used a raw text salt with a hex or base64 hash.
        byte[] salt = saltPart.getBytes(StandardCharsets.UTF_8);
        if (verifyPbkdf2Combination(password, prf, iterations, salt, decodeHex(hashPart))) return true;
        return verifyPbkdf2Combination(password, prf, iterations, salt, decodeBase64(hashPart));
    }

    /**
     * Strict PBKDF2 for the unambiguous formats.
     *
     * @param base64Style true for {@code pbkdf2$iter$saltB64$hashB64} (AuthMe PBKDF2BASE64),
     *                    false for Django {@code pbkdf2_alg$iter$rawSalt$hashB64}
     */
    private static boolean verifyPbkdf2(char[] password, String payload, String prf,
                                        boolean base64Style, boolean djangoStyle) {
        // Both unambiguous formats split into exactly 4 parts with no leading empty segment:
        // ["pbkdf2", iter, salt, hash] and ["pbkdf2_<alg>", iter, salt, hash].
        String[] parts = payload.split("\\$", -1);
        if (parts.length != 4) return false;
        if (base64Style && !parts[0].equals("pbkdf2")) return false;
        if (djangoStyle && !parts[0].startsWith("pbkdf2_")) return false;
        if (!base64Style && !djangoStyle) return false;
        int iterIndex = djangoStyle || base64Style ? 1 : 2;
        int saltIndex = iterIndex + 1;
        int hashIndex = iterIndex + 2;
        int iterations = parseIterations(parts[iterIndex]);
        if (iterations < 0) return false;
        String saltPart = parts[saltIndex];
        String hashPart = parts[hashIndex];
        if (saltPart.isEmpty() || hashPart.isEmpty()) return false;
        byte[] salt;
        if (base64Style) {
            // AuthMe Pbkdf2Base64: pbkdf2$iter$salt_base64$hash_base64 (exact encodings).
            salt = decodeBase64(saltPart);
            byte[] expected = decodeBase64(hashPart);
            return salt != null && expected != null
                    && verifyPbkdf2Combination(password, prf, iterations, salt, expected);
        }
        // pbkdf2_<alg>$ prefix: salt is raw text; the hash is base64 (Django) or hex (AuthMe
        // Pbkdf2) — exactly the two documented encodings for this ambiguous prefix.
        salt = saltPart.getBytes(StandardCharsets.UTF_8);
        if (verifyPbkdf2Combination(password, prf, iterations, salt, decodeBase64(hashPart))) return true;
        return verifyPbkdf2Combination(password, prf, iterations, salt, decodeHex(hashPart));
    }

    private static boolean verifyPbkdf2Combination(char[] password, String prf, int iterations,
                                                   byte[] salt, byte[] expected) {
        if (expected == null || expected.length == 0 || expected.length > MAX_DERIVED_BYTES) return false;
        if (salt.length == 0 || salt.length > MAX_SALT_BYTES) return false;
        try {
            PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(digestFor(prf));
            generator.init(utf8(password), salt, iterations);
            byte[] actual = ((KeyParameter) generator.generateDerivedMacParameters(expected.length * 8)).getKey();
            return MessageDigest.isEqual(actual, expected);
        } catch (RuntimeException ex) {
            return false;
        }
    }

    private static int parseIterations(String part) {
        try {
            int iterations = Integer.parseInt(part);
            return iterations >= 1 && iterations <= MAX_PBKDF2_ITERATIONS ? iterations : -1;
        } catch (NumberFormatException ex) {
            return -1;
        }
    }

    // ---------------------------------------------------------------- simple digests

    private static boolean verifyHexDigest(char[] password, String hex, String algorithm, int hexLength) {
        if (hex == null || hex.length() != hexLength) return false;
        byte[] expected = decodeHex(hex);
        if (expected == null) return false;
        try {
            byte[] actual = MessageDigest.getInstance(algorithm).digest(utf8(password));
            return MessageDigest.isEqual(actual, expected);
        } catch (Exception ex) {
            return false;
        }
    }

    /** AuthMe {@code $SHA$salt$hex}: sha256(sha256hex(password) + salt). */
    private static boolean verifyAuthMeSha256(char[] password, String payload) {
        String[] parts = payload.split("\\$", -1);
        if (parts.length != 4 || !parts[0].isEmpty() || !parts[1].equals("SHA")
                || parts[2].isEmpty() || parts[3].length() != 64) return false;
        byte[] expected = decodeHex(parts[3]);
        if (expected == null) return false;
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            String inner = HexFormat.of().formatHex(sha256.digest(utf8(password)));
            byte[] actual = sha256.digest((inner + parts[2]).getBytes(StandardCharsets.UTF_8));
            return MessageDigest.isEqual(actual, expected);
        } catch (Exception ex) {
            return false;
        }
    }

    // ---------------------------------------------------------------- crypt(3)

    private static boolean verifyShaCrypt(char[] password, String payload) {
        // Bound the declared rounds before doing any work (VoidAuthShaCrypt accepts up to
        // 999,999,999, which would be a denial-of-service vector from a foreign source).
        int roundsMarker = payload.indexOf("rounds=");
        if (roundsMarker >= 0) {
            int end = payload.indexOf('$', roundsMarker);
            String number = end < 0 ? payload.substring(roundsMarker + 7) : payload.substring(roundsMarker + 7, end);
            try {
                if (Long.parseLong(number) > MAX_CRYPT_ROUNDS) return false;
            } catch (NumberFormatException ex) {
                return false;
            }
        }
        return VoidAuthShaCrypt.verify(password, payload);
    }

    // ---------------------------------------------------------------- helpers

    private static String stripPrefix(String payload, String prefix) {
        return payload.regionMatches(true, 0, prefix, 0, prefix.length())
                ? payload.substring(prefix.length()) : payload;
    }

    private static Digest digestFor(String algorithm) {
        return switch (algorithm) {
            case "SHA-256" -> new SHA256Digest();
            case "SHA-512" -> new SHA512Digest();
            case "SHA-1" -> new SHA1Digest();
            default -> throw new IllegalArgumentException("Unsupported digest " + algorithm);
        };
    }

    /** Strict standard Base64, tolerating missing padding as used by PHC strings. */
    private static byte[] decodeBase64(String value) {
        if (value == null || value.isEmpty()) return null;
        try {
            return Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException ex) {
            try {
                int pad = (4 - value.length() % 4) % 4;
                return Base64.getDecoder().decode(value + "=".repeat(pad));
            } catch (IllegalArgumentException ex2) {
                return null;
            }
        }
    }

    private static byte[] decodeHex(String value) {
        if (value == null || value.length() % 2 != 0) return null;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return null;
        }
        try {
            return HexFormat.of().parseHex(value);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private static byte[] utf8(char[] password) {
        return new String(password).getBytes(StandardCharsets.UTF_8);
    }
}
