package dev.voidauth.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * Detects, tags and verifies password hashes left behind by other authentication plugins.
 *
 * <p>Supported legacy formats: unsalted SHA-256/SHA-512/MD5 hex (optionally prefixed with
 * {@code $SHA256$}/{@code $SHA512$}/{@code $MD5$}), bcrypt ({@code $2a$}/{@code $2b$}/{@code $2y$}),
 * PBKDF2 in the AuthMe style ({@code $pbkdf2-<alg>$<iterations>$<salt>$<hash>}, base64 parts) and in
 * the Django style ({@code pbkdf2_<alg>$<iterations>$<salt>$<hash>}, raw salt), and traditional Unix
 * crypt(3) strings ({@code $1$}, {@code $5$}, {@code $6$}) verified by {@link VoidAuthShaCrypt}.</p>
 *
 * <p>Legacy hashes are persisted in a tagged form, {@code {TAG}payload}, so the scheme survives
 * storage and can be upgraded transparently: {@link #verifyWith(char[], String,
 * VoidAuthPasswordStorage)} accepts a legacy hash once and {@link #needsRehash(String,
 * VoidAuthPasswordStorage)} reports that the stored value should be replaced with Argon2id at the
 * next successful login. Plaintext passwords are never persisted and never accepted from storage:
 * {@link #forStorage(String, VoidAuthPasswordStorage)} hashes them with Argon2id immediately.</p>
 */
public final class VoidAuthLegacyHash {

    /** Persisted hash schemes, including the current Argon2id one. */
    public enum Scheme {
        ARGON2ID("ARGON2ID"),
        BCRYPT("BCRYPT"),
        PBKDF2_SHA256("PBKDF2-SHA256"),
        PBKDF2_SHA512("PBKDF2-SHA512"),
        PBKDF2_SHA1("PBKDF2-SHA1"),
        SHA256("SHA256"),
        AUTHME_SHA256("AUTHME-SHA256"),
        SHA512("SHA512"),
        MD5("MD5"),
        SHA_CRYPT("SHA-CRYPT"),
        /** AuthMe {@code PBKDF2BASE64}: {@code pbkdf2$<iterations>$<salt_base64>$<hash_base64>}. */
        PBKDF2_BASE64("PBKDF2-BASE64"),
        /** {@code $2x$} bcrypt: hash computed with the legacy sign-extension bug; verified with the correct algorithm. */
        BCRYPT_X("BCRYPT-X"),
        /** Recognized Argon2 variants that VoidAuth cannot verify; persisted tagged, never accepted. */
        ARGON2I("ARGON2I"),
        ARGON2D("ARGON2D"),
        ARGON2_OTHER("ARGON2-OTHER"),
        /** Detected only; never persisted and never accepted by {@link #verify}. */
        PLAINTEXT("PLAINTEXT");

        private final String tag;

        Scheme(String tag) {
            this.tag = tag;
        }

        public String tag() {
            return tag;
        }

        public static Scheme fromTag(String tag) {
            for (Scheme scheme : values()) {
                if (scheme.tag.equals(tag)) return scheme;
            }
            return null;
        }
    }

    private static final int MAX_PBKDF2_ITERATIONS = 10_000_000;
    private static final int MAX_DERIVED_BYTES = 128;

    private VoidAuthLegacyHash() { }

    /**
     * Detects the scheme of a stored password value, tagged ({@code {TAG}payload}) or raw.
     *
     * @return the scheme, {@link Scheme#PLAINTEXT} for values that match no known hash format,
     *         or {@code null} for null/blank input
     */
    public static Scheme detect(String stored) {
        if (stored == null) return null;
        String value = stored.trim();
        if (value.isEmpty()) return null;
        String tag = tagOf(value);
        if (tag != null) {
            Scheme tagged = Scheme.fromTag(tag);
            if (tagged == null) return Scheme.PLAINTEXT;
            return tagged == Scheme.PLAINTEXT ? Scheme.PLAINTEXT : tagged;
        }
        String payload = value;
        if (payload.startsWith("$argon2id$")) return Scheme.ARGON2ID;
        if (payload.startsWith("$argon2i$")) return Scheme.ARGON2I;
        if (payload.startsWith("$argon2d$")) return Scheme.ARGON2D;
        if (payload.startsWith("$argon2")) return Scheme.ARGON2_OTHER;
        if (payload.startsWith("$2x$")) return Scheme.BCRYPT_X;
        if (payload.startsWith("$2")) return Scheme.BCRYPT;
        Scheme pbkdf2 = detectPbkdf2(payload);
        if (pbkdf2 != null) return pbkdf2;
        if (VoidAuthShaCrypt.isCrypt(payload)) return Scheme.SHA_CRYPT;
        if (payload.startsWith("$SHA$")) return Scheme.AUTHME_SHA256;
        if (payload.startsWith("$SHA256$")) return hexLength(payload.substring(8), 64) ? Scheme.SHA256 : Scheme.PLAINTEXT;
        if (payload.startsWith("$SHA512$")) return hexLength(payload.substring(8), 128) ? Scheme.SHA512 : Scheme.PLAINTEXT;
        if (payload.startsWith("$MD5$")) return hexLength(payload.substring(5), 32) ? Scheme.MD5 : Scheme.PLAINTEXT;
        if (hexLength(payload, 64)) return Scheme.SHA256;
        if (hexLength(payload, 128)) return Scheme.SHA512;
        if (hexLength(payload, 32)) return Scheme.MD5;
        return Scheme.PLAINTEXT;
    }

    /** True when the stored value carries a {@code {TAG}} prefix. */
    public static boolean isTagged(String stored) {
        return tagOf(stored) != null;
    }

    /** Returns the {@code {TAG}} prefix of a stored value, or {@code null} when untagged. */
    public static String tagOf(String stored) {
        if (stored == null || stored.length() < 3 || stored.charAt(0) != '{') return null;
        int end = stored.indexOf('}');
        if (end <= 1) return null;
        String tag = stored.substring(1, end);
        return tag.matches("[A-Z0-9-]+") ? tag : null;
    }

    /** Strips a {@code {TAG}} prefix when present. */
    public static String untag(String stored) {
        String tag = tagOf(stored);
        return tag == null ? stored : stored.substring(tag.length() + 2);
    }

    /** Tags a legacy payload so its scheme survives storage. */
    public static String tag(Scheme scheme, String payload) {
        return "{" + scheme.tag() + "}" + payload;
    }

    /**
     * Verifies a password against a stored legacy (non-Argon2id) hash. Argon2id and plaintext
     * values are rejected here; use {@link #verifyWith(char[], String, VoidAuthPasswordStorage)}
     * to accept every persisted format.
     */
    public static boolean verify(char[] password, String stored) {
        if (password == null || password.length == 0 || stored == null) return false;
        Scheme scheme = detect(stored);
        if (scheme == null || scheme == Scheme.ARGON2ID || scheme == Scheme.PLAINTEXT) return false;
        String payload = untag(stored.trim());
        try {
            return switch (scheme) {
                case BCRYPT -> verifyBcrypt(password, payload);
                case PBKDF2_SHA256 -> verifyPbkdf2(password, payload, "SHA-256");
                case PBKDF2_SHA512 -> verifyPbkdf2(password, payload, "SHA-512");
                case PBKDF2_SHA1 -> verifyPbkdf2(password, payload, "SHA-1");
                case SHA256 -> verifyHexDigest(password, payload, "SHA-256", 64);
                case AUTHME_SHA256 -> verifyAuthMeSha256(password, payload);
                case SHA512 -> verifyHexDigest(password, payload, "SHA-512", 128);
                case MD5 -> verifyHexDigest(password, payload, "MD5", 32);
                case SHA_CRYPT -> VoidAuthShaCrypt.verify(password, payload);
                // New formats delegate to the bounded standard verifier (strict encodings,
                // cost limits); Argon2 variants other than id never authenticate.
                case PBKDF2_BASE64, BCRYPT_X -> VoidAuthCredentialVerifiers.verify(password, payload);
                case ARGON2I, ARGON2D, ARGON2_OTHER -> false;
                default -> false;
            };
        } catch (Exception ex) {
            return false;
        }
    }

    /**
     * Verifies a password against any persisted format: Argon2id through {@code argon2} and every
     * legacy scheme through {@link #verify(char[], String)}.
     */
    public static boolean verifyWith(char[] password, String stored, VoidAuthPasswordStorage argon2) {
        if (argon2 == null) throw new IllegalArgumentException("argon2 storage is required");
        if (stored == null) return false;
        if (detect(stored) == Scheme.ARGON2ID) return argon2.verify(password, untag(stored.trim()));
        return verify(password, stored);
    }

    /**
     * True when the stored value is not a current-parameter Argon2id hash, i.e. a legacy hash that
     * should be replaced with Argon2id after one successful verification.
     */
    public static boolean needsRehash(String stored, VoidAuthPasswordStorage argon2) {
        if (argon2 == null) throw new IllegalArgumentException("argon2 storage is required");
        if (detect(stored) != Scheme.ARGON2ID) return true;
        return argon2.needsRehash(untag(stored.trim()));
    }

    /**
     * Converts a raw value read from a foreign database into the string VoidAuth persists.
     *
     * <p>Plaintext is hashed with Argon2id immediately and never persisted; known legacy hashes are
     * stored tagged; Argon2id values pass through unchanged.</p>
     *
     * @return the persistable hash, or {@code null} for null/blank input
     */
    public static String forStorage(String rawValue, VoidAuthPasswordStorage argon2) {
        if (argon2 == null) throw new IllegalArgumentException("argon2 storage is required");
        if (rawValue == null) return null;
        String value = rawValue.trim();
        if (value.isEmpty()) return null;
        Scheme scheme = detect(value);
        if (scheme == null) return null;
        if (scheme == Scheme.ARGON2ID) return untag(value);
        if (scheme == Scheme.PLAINTEXT) return argon2.hash(value.toCharArray());
        return tag(scheme, untag(value));
    }

    private static Scheme detectPbkdf2(String payload) {
        String lower = payload.toLowerCase(Locale.ROOT);
        if (lower.startsWith("$pbkdf2-sha256$") || lower.startsWith("$pbkdf2$")) return Scheme.PBKDF2_SHA256;
        if (lower.startsWith("$pbkdf2-sha512$")) return Scheme.PBKDF2_SHA512;
        if (lower.startsWith("$pbkdf2-sha1$")) return Scheme.PBKDF2_SHA1;
        if (lower.startsWith("pbkdf2_sha256$")) return Scheme.PBKDF2_SHA256;
        if (lower.startsWith("pbkdf2_sha512$")) return Scheme.PBKDF2_SHA512;
        if (lower.startsWith("pbkdf2_sha1$")) return Scheme.PBKDF2_SHA1;
        // AuthMe PBKDF2BASE64: pbkdf2$<iterations>$<salt_base64>$<hash_base64> (no leading $)
        if (lower.startsWith("pbkdf2$")) return Scheme.PBKDF2_BASE64;
        return null;
    }

    private static boolean verifyBcrypt(char[] password, String payload) {
        if (!payload.startsWith("$2")) return false;
        // bcprov 1.87 API: checkPassword parses the cost and the 128-bit salt out of the full hash.
        // $2b$/$2y$/$2x$ are normalized to $2a$; identical for the ASCII passwords used in migration.
        String normalized;
        if (payload.startsWith("$2a$") || payload.startsWith("$2b$") || payload.startsWith("$2y$")
                || payload.startsWith("$2x$")) {
            normalized = payload.startsWith("$2a$") ? payload : "$2a$" + payload.substring(4);
        } else if (payload.startsWith("$2$")) {
            normalized = "$2a$" + payload.substring(3);
        } else {
            return false;
        }
        try {
            return OpenBSDBCrypt.checkPassword(normalized, password);
        } catch (RuntimeException ex) {
            return false;
        }
    }

    private static boolean verifyPbkdf2(char[] password, String payload, String algorithm) {
        boolean djangoStyle = !payload.startsWith("$");
        String[] parts = payload.split("\\$", -1);
        int offset = djangoStyle ? 0 : 1;
        if (djangoStyle ? parts.length != 4 : (parts.length != 5 || !parts[0].isEmpty())) return false;
        String iterationPart = parts[offset + 1];
        String saltPart = parts[offset + 2];
        String hashPart = parts[offset + 3];
        int iterations;
        try {
            iterations = Integer.parseInt(iterationPart);
        } catch (NumberFormatException ex) {
            return false;
        }
        if (iterations < 1 || iterations > MAX_PBKDF2_ITERATIONS) return false;
        // The Django style stores the salt raw; AuthMe stores it base64. The raw candidate is
        // always tried: a base64 salt decoded the other way simply fails to match.
        List<byte[]> salts = decodeCandidates(saltPart, true);
        List<byte[]> hashes = decodeCandidates(hashPart, true);
        for (byte[] expected : hashes) {
            if (expected.length == 0 || expected.length > MAX_DERIVED_BYTES) continue;
            for (byte[] salt : salts) {
                if (salt.length == 0 || salt.length > 256) continue;
                byte[] actual = pbkdf2(utf8(password), salt, iterations, expected.length, algorithm);
                if (actual != null && MessageDigest.isEqual(actual, expected)) return true;
            }
        }
        return false;
    }

    private static byte[] pbkdf2(byte[] password, byte[] salt, int iterations, int derivedBytes, String algorithm) {
        try {
            PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(digestFor(algorithm));
            generator.init(password, salt, iterations);
            // BC takes the output length in BITS; without *8 every derived key is 8x too short.
            return ((KeyParameter) generator.generateDerivedMacParameters(derivedBytes * 8)).getKey();
        } catch (Exception ex) {
            return null;
        }
    }

    private static org.bouncycastle.crypto.Digest digestFor(String algorithm) {
        return switch (algorithm) {
            case "SHA-256" -> new SHA256Digest();
            case "SHA-512" -> new SHA512Digest();
            case "SHA-1" -> new SHA1Digest();
            default -> throw new IllegalArgumentException("Unsupported digest " + algorithm);
        };
    }

    /** Base64, hex and (optionally) raw-text decodings of a stored salt or hash segment. */
    private static List<byte[]> decodeCandidates(String segment, boolean rawAllowed) {
        List<byte[]> candidates = new ArrayList<>(3);
        if (segment == null || segment.isEmpty()) return candidates;
        try {
            byte[] base64 = Base64.getMimeDecoder().decode(segment);
            if (base64.length > 0) candidates.add(base64);
        } catch (IllegalArgumentException ignored) {
            // not base64; try the other encodings
        }
        if (segment.matches("[0-9a-fA-F]+") && segment.length() % 2 == 0) {
            try {
                candidates.add(HexFormat.of().parseHex(segment));
            } catch (IllegalArgumentException ignored) {
                // not hex either
            }
        }
        if (rawAllowed) candidates.add(segment.getBytes(StandardCharsets.UTF_8));
        return candidates;
    }

    private static boolean verifyHexDigest(char[] password, String payload, String algorithm, int hexLength) {
        String hex = payload;
        String prefix = "$" + algorithm.replace("-", "") + "$";
        if (hex.startsWith(prefix)) hex = hex.substring(prefix.length());
        if (!hexLength(hex, hexLength)) return false;
        try {
            byte[] digest = MessageDigest.getInstance(algorithm).digest(utf8(password));
            String computed = HexFormat.of().formatHex(digest);
            return MessageDigest.isEqual(computed.getBytes(StandardCharsets.US_ASCII),
                    hex.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII));
        } catch (Exception ex) {
            return false;
        }
    }

    private static boolean verifyAuthMeSha256(char[] password, String payload) throws Exception {
        String[] parts = payload.split("\\$", -1);
        if (parts.length != 4 || !parts[0].isEmpty() || !parts[1].equals("SHA")
                || parts[2].isEmpty() || !hexLength(parts[3], 64)) return false;
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        String inner = HexFormat.of().formatHex(sha256.digest(utf8(password)));
        byte[] actual = sha256.digest((inner + parts[2]).getBytes(StandardCharsets.UTF_8));
        return MessageDigest.isEqual(actual, HexFormat.of().parseHex(parts[3]));
    }

    private static boolean hexLength(String value, int expected) {
        if (value == null || value.length() != expected) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
        return true;
    }

    private static byte[] utf8(char[] password) {
        return new String(password).getBytes(StandardCharsets.UTF_8);
    }
}
