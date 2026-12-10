package dev.voidauth.core;

import java.util.List;
import java.util.Locale;

/**
 * Strict, evidence-based detection of password-credential formats found in foreign sources.
 *
 * <p>Detection never trims or rewrites the input: a plaintext password may legitimately begin or
 * end with whitespace, so bytes are preserved exactly as read. A value that matches no known
 * format is {@link #UNKNOWN}, never "plaintext": an unrecognized hash must be quarantined, not
 * turned into a new password. {@link #PLAINTEXT} is produced only by an explicit opt-in
 * ({@link Detection#explicitPlaintext(String)}), never by guessing from length or content.</p>
 *
 * <p>Formats are identified by markers (prefixes, structure), not by length alone. When a value
 * could plausibly be more than one thing (for example a 64-character hex string), the detection
 * reports {@link Confidence#HEURISTIC} and lists the alternatives, so the caller can require an
 * explicit profile mapping instead of guessing.</p>
 */
public enum VoidAuthHashFormat {

    ARGON2ID(true),
    ARGON2I(false),
    ARGON2D(false),
    /** Any other {@code $argon2...} variant: recognized as Argon2 but not verifiable here. */
    ARGON2_OTHER(false),
    /** {@code $2a$}/{@code $2b$}/{@code $2y$} bcrypt. */
    BCRYPT(true),
    /**
     * {@code $2x$} bcrypt: denotes a hash computed with the legacy sign-extension bug. It is
     * verified with the correct algorithm; original non-ASCII passwords affected by the bug may
     * fail verification and must then go through recovery instead of being accepted blindly.
     */
    BCRYPT_X(true),
    /** AuthMe style {@code $pbkdf2-sha256$...} (salt and hash encoding per AuthMe class). */
    PBKDF2_AUTHME_SHA256(true),
    PBKDF2_AUTHME_SHA512(true),
    PBKDF2_AUTHME_SHA1(true),
    /** AuthMe {@code PBKDF2BASE64}: {@code pbkdf2$<iterations>$<salt_base64>$<hash_base64>}. */
    PBKDF2_BASE64(true),
    /** Django style {@code pbkdf2_sha256$<iterations>$<raw salt>$<hash_base64>}. */
    PBKDF2_DJANGO_SHA256(true),
    PBKDF2_DJANGO_SHA512(true),
    PBKDF2_DJANGO_SHA1(true),
    SHA256(true),
    SHA512(true),
    MD5(true),
    /** AuthMe default {@code $SHA$<salt>$<hex>}. */
    AUTHME_SHA256(true),
    /** Modular crypt(3): {@code $1$}, {@code $5$}, {@code $6$}. */
    SHA_CRYPT(true),
    /** Only via explicit opt-in; never auto-detected. */
    PLAINTEXT(false),
    /** No known format. */
    UNKNOWN(false);

    private final boolean verifiable;

    VoidAuthHashFormat(boolean verifiable) {
        this.verifiable = verifiable;
    }

    /** True when {@link VoidAuthCredentialVerifiers} can verify this format today. */
    public boolean verifiable() {
        return verifiable;
    }

    /**
     * The {@code {TAG}} used when this format is persisted by VoidAuth, or {@code null} for
     * formats stored raw (Argon2id) or never persisted (PLAINTEXT/UNKNOWN). Tags match
     * {@link VoidAuthLegacyHash.Scheme} tags so the existing login path can verify them.
     */
    public String storageTag() {
        return switch (this) {
            case ARGON2ID -> null;
            case ARGON2I -> "ARGON2I";
            case ARGON2D -> "ARGON2D";
            case ARGON2_OTHER -> "ARGON2-OTHER";
            case BCRYPT -> "BCRYPT";
            case BCRYPT_X -> "BCRYPT-X";
            case PBKDF2_AUTHME_SHA256, PBKDF2_DJANGO_SHA256 -> "PBKDF2-SHA256";
            case PBKDF2_AUTHME_SHA512, PBKDF2_DJANGO_SHA512 -> "PBKDF2-SHA512";
            case PBKDF2_AUTHME_SHA1, PBKDF2_DJANGO_SHA1 -> "PBKDF2-SHA1";
            case PBKDF2_BASE64 -> "PBKDF2-BASE64";
            case SHA256 -> "SHA256";
            case SHA512 -> "SHA512";
            case MD5 -> "MD5";
            case AUTHME_SHA256 -> "AUTHME-SHA256";
            case SHA_CRYPT -> "SHA-CRYPT";
            case PLAINTEXT, UNKNOWN -> null;
        };
    }

    /** How confidently the format was identified. */
    public enum Confidence {
        /** Unambiguous marker (for example {@code $argon2id$} or {@code $2b$}). */
        EXACT,
        /** Recognized prefix, but the same prefix has variants that need the profile to disambiguate. */
        PREFIX,
        /** Identified only by shape (length/charset); several formats may share it. */
        HEURISTIC
    }

    /** Result of detecting the format of one raw stored value. */
    public record Detection(VoidAuthHashFormat format, String payload, String salt,
                            Confidence confidence, List<String> ambiguities) {

        public Detection {
            ambiguities = ambiguities == null ? List.of() : List.copyOf(ambiguities);
        }

        /** A recognized, verifiable password hash. */
        public boolean isRecognizedHash() {
            return format != PLAINTEXT && format != UNKNOWN;
        }

        static Detection of(VoidAuthHashFormat format, String payload, Confidence confidence,
                            List<String> ambiguities) {
            return new Detection(format, payload, null, confidence, ambiguities);
        }

        static Detection of(VoidAuthHashFormat format, String payload, String salt,
                            Confidence confidence) {
            return new Detection(format, payload, salt, confidence, List.of());
        }

        /** Explicit plaintext, only usable when the profile opts in. The value is kept verbatim. */
        public static Detection explicitPlaintext(String value) {
            return new Detection(PLAINTEXT, value, null, Confidence.EXACT, List.of());
        }

        public static Detection unknown(String reason) {
            return new Detection(UNKNOWN, reason, null, Confidence.EXACT, List.of());
        }
    }

    /**
     * Detects the format of a raw stored value without modifying it.
     *
     * @param raw the value exactly as read from the source; may be {@code null}
     * @return the detection; never {@code null}
     */
    public static Detection detect(String raw) {
        if (raw == null || raw.isEmpty()) {
            return Detection.unknown("empty");
        }
        String value = raw;
        String lower = value.toLowerCase(Locale.ROOT);

        if (lower.startsWith("$argon2id$")) return Detection.of(ARGON2ID, value, Confidence.EXACT, List.of());
        if (lower.startsWith("$argon2i$")) return Detection.of(ARGON2I, value, Confidence.EXACT, List.of());
        if (lower.startsWith("$argon2d$")) return Detection.of(ARGON2D, value, Confidence.EXACT, List.of());
        if (lower.startsWith("$argon2")) return Detection.of(ARGON2_OTHER, value, Confidence.EXACT, List.of());

        if (lower.startsWith("$2x$")) return Detection.of(BCRYPT_X, value, Confidence.EXACT, List.of());
        if (value.startsWith("$2")) return Detection.of(BCRYPT, value, Confidence.EXACT, List.of());

        if (lower.startsWith("$pbkdf2-sha256$") || lower.startsWith("$pbkdf2$")) {
            return Detection.of(PBKDF2_AUTHME_SHA256, value, Confidence.PREFIX,
                    List.of("salt/hash encoding depends on the AuthMe version"));
        }
        if (lower.startsWith("$pbkdf2-sha512$")) return Detection.of(PBKDF2_AUTHME_SHA512, value, Confidence.EXACT, List.of());
        if (lower.startsWith("$pbkdf2-sha1$")) return Detection.of(PBKDF2_AUTHME_SHA1, value, Confidence.EXACT, List.of());
        if (lower.startsWith("pbkdf2$")) return Detection.of(PBKDF2_BASE64, value, Confidence.EXACT, List.of());
        // The pbkdf2_<alg>$ prefix is produced by two documented writers with different hash
        // encodings: AuthMe's Pbkdf2 (hex, uppercase) and Django (base64). The prefix alone
        // cannot tell them apart, so the verifier tries exactly those two encodings.
        if (lower.startsWith("pbkdf2_sha256$")) {
            return Detection.of(PBKDF2_DJANGO_SHA256, value, Confidence.PREFIX,
                    List.of("hash is hex (AuthMe Pbkdf2) or base64 (Django)"));
        }
        if (lower.startsWith("pbkdf2_sha512$")) {
            return Detection.of(PBKDF2_DJANGO_SHA512, value, Confidence.PREFIX,
                    List.of("hash is hex (AuthMe) or base64 (Django)"));
        }
        if (lower.startsWith("pbkdf2_sha1$")) {
            return Detection.of(PBKDF2_DJANGO_SHA1, value, Confidence.PREFIX,
                    List.of("hash is hex (AuthMe) or base64 (Django)"));
        }

        if (VoidAuthShaCrypt.isCrypt(value)) return Detection.of(SHA_CRYPT, value, Confidence.EXACT, List.of());
        if (lower.startsWith("$sha$")) return Detection.of(AUTHME_SHA256, value, Confidence.EXACT, List.of());
        if (lower.startsWith("$sha256$")) {
            return hexDigest(value.substring(8), 64) ? Detection.of(SHA256, value, Confidence.PREFIX, List.of())
                    : Detection.unknown("$SHA256$ prefix with non-hex payload");
        }
        if (lower.startsWith("$sha512$")) {
            return hexDigest(value.substring(8), 128) ? Detection.of(SHA512, value, Confidence.PREFIX, List.of())
                    : Detection.unknown("$SHA512$ prefix with non-hex payload");
        }
        if (lower.startsWith("$md5$")) {
            return hexDigest(value.substring(5), 32) ? Detection.of(MD5, value, Confidence.PREFIX, List.of())
                    : Detection.unknown("$MD5$ prefix with non-hex payload");
        }

        if (hexDigest(value, 128)) {
            return Detection.of(SHA512, value, Confidence.HEURISTIC,
                    List.of("64-byte hex could also be another digest; profile must confirm SHA-512"));
        }
        if (hexDigest(value, 64)) {
            return Detection.of(SHA256, value, Confidence.HEURISTIC,
                    List.of("32-byte hex could also be another digest; profile must confirm SHA-256"));
        }
        if (hexDigest(value, 32)) {
            return Detection.of(MD5, value, Confidence.HEURISTIC,
                    List.of("16-byte hex could also be a truncated digest; profile must confirm MD5"));
        }

        return Detection.unknown("no known hash marker");
    }

    private static boolean hexDigest(String value, int expectedChars) {
        if (value == null || value.length() != expectedChars) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
        return true;
    }
}
