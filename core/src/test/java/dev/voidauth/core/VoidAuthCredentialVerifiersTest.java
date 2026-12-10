package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;
import org.junit.jupiter.api.Test;

/** The standard verifier checks real fixtures of each format and fails closed on hostile input. */
final class VoidAuthCredentialVerifiersTest {

    private final VoidAuthPasswordStorage storage = new VoidAuthPasswordStorage(8192, 1, 1);

    private static byte[] pbkdf2(String prf, String password, byte[] salt, int iterations, int bytes) {
        var digest = switch (prf) {
            case "SHA-256" -> new org.bouncycastle.crypto.digests.SHA256Digest();
            case "SHA-512" -> new org.bouncycastle.crypto.digests.SHA512Digest();
            default -> new org.bouncycastle.crypto.digests.SHA1Digest();
        };
        var generator = new PKCS5S2ParametersGenerator(digest);
        generator.init(password.getBytes(StandardCharsets.UTF_8), salt, iterations);
        return ((KeyParameter) generator.generateDerivedMacParameters(bytes * 8)).getKey();
    }

    private static String bcrypt(String password) {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        String hash = OpenBSDBCrypt.generate(password.toCharArray(), salt, 4);
        // bcprov 1.87 emits $2y$; normalize to $2a$ so the variant replacements below apply
        return "$2a$" + hash.substring(4);
    }

    private static String hex(byte[] value) {
        return HexFormat.of().formatHex(value);
    }

    private static String sha256Hex(String value) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    }

    private static boolean verify(String password, String stored) {
        return VoidAuthCredentialVerifiers.verify(password.toCharArray(), stored);
    }

    @Test void argon2idRoundTrip() {
        String hash = storage.hash("secret".toCharArray());
        assertTrue(verify("secret", hash));
        assertFalse(verify("secret2", hash));
        assertFalse(verify("", hash));
    }

    @Test void argon2RejectsHostileParametersBeforeComputing() {
        // memory above the cap
        assertFalse(verify("secret", "$argon2id$v=19$m=99999999,t=1,p=1$c2FsdHNhbHQ$c2FsdA"));
        // iterations above the cap
        assertFalse(verify("secret", "$argon2id$v=19$m=8,t=999,p=1$c2FsdHNhbHQ$c2FsdA"));
        // parallelism above the cap
        assertFalse(verify("secret", "$argon2id$v=19$m=8,t=1,p=99$c2FsdHNhbHQ$c2FsdA"));
        // argon2i/argon2d are never verified
        assertFalse(verify("secret", "$argon2i$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$c2FsdA"));
        assertFalse(verify("secret", "$argon2d$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$c2FsdA"));
        // malformed PHC
        assertFalse(verify("secret", "$argon2id$v=99$m=8,t=1,p=1$c2FsdHNhbHQ$c2FsdA"));
    }

    @Test void bcryptVariantsAndCostLimit() {
        String hash = bcrypt("bcrypt-pass");
        assertTrue(hash.startsWith("$2a$"));
        assertTrue(verify("bcrypt-pass", hash));
        assertTrue(verify("bcrypt-pass", hash.replace("$2a$", "$2b$")));
        assertTrue(verify("bcrypt-pass", hash.replace("$2a$", "$2y$")));
        // $2x$ marks a legacy-bug hash; ASCII passwords verify with the correct algorithm
        assertTrue(verify("bcrypt-pass", hash.replace("$2a$", "$2x$")));
        assertFalse(verify("bcrypt-pas", hash));
        // absurd cost factor is rejected before any work
        assertFalse(verify("bcrypt-pass", "$2a$99$" + hash.substring(7)));
        assertFalse(verify("bcrypt-pass", "$2a$xx$" + hash.substring(7)));
    }

    @Test void authMePbkdf2Base64ExactEncoding() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        String saltB64 = Base64.getEncoder().encodeToString(salt); // AuthMe uses padding
        String hashB64 = Base64.getEncoder().encodeToString(pbkdf2("SHA-256", "b64-pass", salt, 1000, 32));
        String stored = "pbkdf2$1000$" + saltB64 + "$" + hashB64;
        assertTrue(verify("b64-pass", stored));
        assertFalse(verify("b64-pas", stored));
    }

    @Test void pbkdf2PrefixHashIsHexOrBase64() {
        byte[] salt = "salttext".getBytes(StandardCharsets.UTF_8);
        // AuthMe Pbkdf2: pbkdf2_sha256$rounds$salt$HEXUPPER (64 bytes -> 128 hex chars)
        String authmeHex = "pbkdf2_sha256$1000$salttext$"
                + hex(pbkdf2("SHA-256", "django-pass", salt, 1000, 64)).toUpperCase();
        assertTrue(verify("django-pass", authmeHex));
        // Django native: same prefix, base64 hash
        String djangoB64 = "pbkdf2_sha256$1000$salttext$"
                + Base64.getEncoder().encodeToString(pbkdf2("SHA-256", "django-pass", salt, 1000, 32));
        assertTrue(verify("django-pass", djangoB64));
        assertFalse(verify("django-pas", authmeHex));
        assertFalse(verify("django-pas", djangoB64));
    }

    @Test void legacyDollarPbkdf2RawSalt() {
        byte[] salt = "salttext".getBytes(StandardCharsets.UTF_8);
        String stored = "$pbkdf2-sha256$1000$salttext$" + hex(pbkdf2("SHA-256", "legacy-pass", salt, 1000, 32));
        assertTrue(verify("legacy-pass", stored));
        assertFalse(verify("legacy-pas", stored));
        String sha512 = "$pbkdf2-sha512$1000$salttext$" + hex(pbkdf2("SHA-512", "legacy-pass", salt, 1000, 64));
        assertTrue(verify("legacy-pass", sha512));
    }

    @Test void pbkdf2IterationCapIsEnforced() {
        // 20M iterations exceeds the 10M cap: rejected before computing
        assertFalse(verify("x", "pbkdf2_sha256$20000000$salt$AAAA"));
        assertFalse(verify("x", "pbkdf2$20000000$QUJD$REVG"));
        assertFalse(verify("x", "$pbkdf2-sha256$abc$salt$AAAA"));
    }

    @Test void simpleDigests() throws Exception {
        assertTrue(verify("pw", sha256Hex("pw")));
        assertTrue(verify("pw", "$SHA256$" + sha256Hex("pw")));
        assertTrue(verify("pw", "$SHA512$" + hex(MessageDigest.getInstance("SHA-512")
                .digest("pw".getBytes(StandardCharsets.UTF_8)))));
        assertTrue(verify("pw", "$MD5$" + hex(MessageDigest.getInstance("MD5")
                .digest("pw".getBytes(StandardCharsets.UTF_8)))));
        assertFalse(verify("pw2", sha256Hex("pw")));
        assertFalse(verify("pw", sha256Hex("pw").substring(0, 63))); // wrong length fails closed
    }

    @Test void authMeSha256Salted() throws Exception {
        String stored = "$SHA$somesalt$" + sha256Hex(sha256Hex("default-pass") + "somesalt");
        assertTrue(verify("default-pass", stored));
        assertFalse(verify("default-pas", stored));
    }

    @Test void shaCryptVectorsAndRoundsCap() {
        // glibc crypt-test.c vector
        assertTrue(verify("Hello world!",
                "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"));
        assertTrue(verify("Hello world!", "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5"));
        assertFalse(verify("Hello world", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"));
        // declared rounds above the cap are rejected before any work
        assertFalse(verify("Hello world!", "$6$rounds=99999999999$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"));
    }

    @Test void failsClosedOnBadInput() throws Exception {
        assertFalse(VoidAuthCredentialVerifiers.verify(null, "$2a$04$abc"));
        assertFalse(verify("pw", null));
        assertFalse(verify("pw", "not-a-known-hash"));
        assertFalse(verify("pw", ""));
        assertFalse(verify("", sha256Hex("")));
        // over-long password rejected
        assertFalse(verify("x".repeat(2000), sha256Hex("pw")));
    }
}
