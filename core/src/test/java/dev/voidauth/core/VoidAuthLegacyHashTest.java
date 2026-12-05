package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.params.KeyParameter;
import org.junit.jupiter.api.Test;

/** Detection, tagged storage and verification of every supported legacy hash format. */
final class VoidAuthLegacyHashTest {

    private final VoidAuthPasswordStorage storage = new VoidAuthPasswordStorage(8192, 1, 1);

    private static String hex(String algorithm, String value) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance(algorithm)
                .digest(value.getBytes(StandardCharsets.UTF_8)));
    }

    private static String pbkdf2(String algorithm, String password, byte[] salt, int iterations, int bytes)
            throws Exception {
        PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(
                algorithm.equals("SHA-512") ? new SHA512Digest() : new SHA256Digest());
        generator.init(password.getBytes(StandardCharsets.UTF_8), salt, iterations);
        return Base64.getEncoder().withoutPadding()
                .encodeToString(((KeyParameter) generator.generateDerivedMacParameters(bytes * 8)).getKey());
    }

    /** bcrypt hash in the $2a$ form, generated with bcprov 1.87's OpenBSDBCrypt.generate. */
    private static String bcrypt(String password) {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return OpenBSDBCrypt.generate(password.toCharArray(), salt, 4);
    }

    @Test void detectsEveryFormat() throws Exception {
        String sha256 = hex("SHA-256", "secret");
        String sha512 = hex("SHA-512", "secret");
        String md5 = hex("MD5", "secret");
        String bcrypt = bcrypt("secret");
        String argon2 = storage.hash("secret".toCharArray());
        assertEquals(VoidAuthLegacyHash.Scheme.SHA256, VoidAuthLegacyHash.detect(sha256));
        assertEquals(VoidAuthLegacyHash.Scheme.SHA256, VoidAuthLegacyHash.detect("$SHA256$" + sha256));
        assertEquals(VoidAuthLegacyHash.Scheme.SHA512, VoidAuthLegacyHash.detect(sha512));
        assertEquals(VoidAuthLegacyHash.Scheme.SHA512, VoidAuthLegacyHash.detect("$SHA512$" + sha512));
        assertEquals(VoidAuthLegacyHash.Scheme.MD5, VoidAuthLegacyHash.detect(md5));
        assertEquals(VoidAuthLegacyHash.Scheme.MD5, VoidAuthLegacyHash.detect("$MD5$" + md5));
        assertEquals(VoidAuthLegacyHash.Scheme.BCRYPT, VoidAuthLegacyHash.detect(bcrypt));
        assertEquals(VoidAuthLegacyHash.Scheme.BCRYPT, VoidAuthLegacyHash.detect(bcrypt.replace("$2a$", "$2y$")));
        assertEquals(VoidAuthLegacyHash.Scheme.PBKDF2_SHA256,
                VoidAuthLegacyHash.detect("$pbkdf2-sha256$5000$AAAA$BBBB"));
        assertEquals(VoidAuthLegacyHash.Scheme.PBKDF2_SHA256, VoidAuthLegacyHash.detect("$pbkdf2$5000$AAAA$BBBB"));
        assertEquals(VoidAuthLegacyHash.Scheme.PBKDF2_SHA512,
                VoidAuthLegacyHash.detect("$pbkdf2-sha512$5000$AAAA$BBBB"));
        assertEquals(VoidAuthLegacyHash.Scheme.PBKDF2_SHA1,
                VoidAuthLegacyHash.detect("pbkdf2_sha1$5000$salt$BBBB"));
        assertEquals(VoidAuthLegacyHash.Scheme.SHA_CRYPT,
                VoidAuthLegacyHash.detect("$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"));
        assertEquals(VoidAuthLegacyHash.Scheme.SHA_CRYPT, VoidAuthLegacyHash.detect("$5$salt$hash"));
        assertEquals(VoidAuthLegacyHash.Scheme.SHA_CRYPT, VoidAuthLegacyHash.detect("$1$salt$hash"));
        assertEquals(VoidAuthLegacyHash.Scheme.ARGON2ID, VoidAuthLegacyHash.detect(argon2));
        assertEquals(VoidAuthLegacyHash.Scheme.SHA256, VoidAuthLegacyHash.detect("{SHA256}" + sha256));
        assertEquals(VoidAuthLegacyHash.Scheme.BCRYPT, VoidAuthLegacyHash.detect("{BCRYPT}" + bcrypt));
        assertEquals(VoidAuthLegacyHash.Scheme.PLAINTEXT, VoidAuthLegacyHash.detect("not-a-hash"));
        assertEquals(VoidAuthLegacyHash.Scheme.PLAINTEXT, VoidAuthLegacyHash.detect("{UNKNOWN}x"));
        assertNull(VoidAuthLegacyHash.detect(null));
        assertNull(VoidAuthLegacyHash.detect("   "));
    }

    @Test void verifiesUnsaltedHexDigests() throws Exception {
        String sha256 = hex("SHA-256", "s3cret!");
        String sha512 = hex("SHA-512", "s3cret!");
        String md5 = hex("MD5", "s3cret!");
        assertTrue(VoidAuthLegacyHash.verify("s3cret!".toCharArray(), sha256));
        assertTrue(VoidAuthLegacyHash.verify("s3cret!".toCharArray(), "{SHA256}" + sha256));
        assertTrue(VoidAuthLegacyHash.verify("s3cret!".toCharArray(), "$SHA256$" + sha256.toUpperCase()));
        assertTrue(VoidAuthLegacyHash.verify("s3cret!".toCharArray(), sha512));
        assertTrue(VoidAuthLegacyHash.verify("s3cret!".toCharArray(), md5));
        assertFalse(VoidAuthLegacyHash.verify("wrong".toCharArray(), sha256));
        assertFalse(VoidAuthLegacyHash.verify("s3cret!".toCharArray(), sha256.substring(1)));
    }

    @Test void verifiesBcrypt() {
        String bcrypt = bcrypt("bcrypt-pass");
        assertTrue(VoidAuthLegacyHash.verify("bcrypt-pass".toCharArray(), bcrypt));
        assertTrue(VoidAuthLegacyHash.verify("bcrypt-pass".toCharArray(), "{BCRYPT}" + bcrypt));
        assertTrue(VoidAuthLegacyHash.verify("bcrypt-pass".toCharArray(), bcrypt.replace("$2a$", "$2y$")));
        assertFalse(VoidAuthLegacyHash.verify("bcrypt-pas".toCharArray(), bcrypt));
    }

    @Test void verifiesPbkdf2AuthMeStyle() throws Exception {
        byte[] salt = "0123456789abcdef".getBytes(StandardCharsets.UTF_8);
        String hash = pbkdf2("SHA-256", "pbkdf2-pass", salt, 5000, 32);
        String stored = "$pbkdf2-sha256$5000$" + Base64.getEncoder().withoutPadding().encodeToString(salt)
                + "$" + hash;
        assertTrue(VoidAuthLegacyHash.verify("pbkdf2-pass".toCharArray(), stored));
        assertTrue(VoidAuthLegacyHash.verify("pbkdf2-pass".toCharArray(), "{PBKDF2-SHA256}" + stored));
        assertFalse(VoidAuthLegacyHash.verify("pbkdf2-pas".toCharArray(), stored));
    }

    @Test void verifiesPbkdf2DjangoStyle() throws Exception {
        byte[] salt = "raw-salt".getBytes(StandardCharsets.UTF_8);
        String hash = pbkdf2("SHA-256", "django-pass", salt, 1000, 32);
        String stored = "pbkdf2_sha256$1000$raw-salt$" + hash;
        assertTrue(VoidAuthLegacyHash.verify("django-pass".toCharArray(), stored));
        assertFalse(VoidAuthLegacyHash.verify("django-pas".toCharArray(), stored));
    }

    @Test void verifiesPbkdf2Sha512() throws Exception {
        byte[] salt = Base64.getDecoder().decode("c2FsdHNhbHQ=");
        String hash = pbkdf2("SHA-512", "long-pass", salt, 1000, 64);
        String stored = "$pbkdf2-sha512$1000$" + Base64.getEncoder().withoutPadding().encodeToString(salt)
                + "$" + hash;
        assertTrue(VoidAuthLegacyHash.verify("long-pass".toCharArray(), stored));
        assertFalse(VoidAuthLegacyHash.verify("long-pas".toCharArray(), stored));
    }

    @Test void verifiesCryptStrings() {
        assertTrue(VoidAuthLegacyHash.verify("Hello world!".toCharArray(),
                "{SHA-CRYPT}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"));
        assertTrue(VoidAuthLegacyHash.verify("Hello world!".toCharArray(),
                "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5"));
        assertTrue(VoidAuthLegacyHash.verify("Hello world!".toCharArray(), "$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1"));
        assertFalse(VoidAuthLegacyHash.verify("Hello world?".toCharArray(),
                "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"));
    }

    @Test void plaintextIsNeverAcceptedFromStorage() {
        assertEquals(VoidAuthLegacyHash.Scheme.PLAINTEXT, VoidAuthLegacyHash.detect("hunter2"));
        assertFalse(VoidAuthLegacyHash.verify("hunter2".toCharArray(), "hunter2"));
        assertFalse(VoidAuthLegacyHash.verify("hunter2".toCharArray(), "{PLAINTEXT}hunter2"));
    }

    @Test void forStorageNeverPersistsPlaintext() {
        String stored = VoidAuthLegacyHash.forStorage("hunter2", storage);
        assertTrue(stored.startsWith("$argon2id$"));
        assertFalse(stored.contains("hunter2"));
        assertTrue(storage.verify("hunter2".toCharArray(), stored));
        assertTrue(VoidAuthLegacyHash.verifyWith("hunter2".toCharArray(), stored, storage));
        assertNull(VoidAuthLegacyHash.forStorage(null, storage));
        assertNull(VoidAuthLegacyHash.forStorage("  ", storage));
    }

    @Test void forStorageTagsLegacyHashesAndPassesArgon2Through() throws Exception {
        String sha256 = hex("SHA-256", "secret");
        assertEquals("{SHA256}" + sha256, VoidAuthLegacyHash.forStorage(sha256, storage));
        assertEquals("{SHA256}" + sha256, VoidAuthLegacyHash.forStorage("{SHA256}" + sha256, storage));
        String argon2 = storage.hash("secret".toCharArray());
        assertEquals(argon2, VoidAuthLegacyHash.forStorage(argon2, storage));
        String bcrypt = bcrypt("secret");
        assertEquals("{BCRYPT}" + bcrypt, VoidAuthLegacyHash.forStorage(bcrypt, storage));
    }

    @Test void legacyHashVerifiesOnceThenUpgradesToArgon2id() throws Exception {
        String sha256 = hex("SHA-256", "upgrade-me");
        String stored = VoidAuthLegacyHash.forStorage(sha256, storage);
        assertEquals("{SHA256}" + sha256, stored);
        // verify-once: the legacy hash still authenticates
        assertTrue(VoidAuthLegacyHash.verifyWith("upgrade-me".toCharArray(), stored, storage));
        assertTrue(VoidAuthLegacyHash.needsRehash(stored, storage));
        // after the upgrade the account is pure Argon2id
        String upgraded = storage.hash("upgrade-me".toCharArray());
        assertTrue(VoidAuthLegacyHash.verifyWith("upgrade-me".toCharArray(), upgraded, storage));
        assertFalse(VoidAuthLegacyHash.needsRehash(upgraded, storage));
        assertEquals(VoidAuthLegacyHash.Scheme.ARGON2ID, VoidAuthLegacyHash.detect(upgraded));
        assertNotEquals(stored, upgraded);
        assertFalse(VoidAuthLegacyHash.verifyWith("wrong".toCharArray(), stored, storage));
    }

    @Test void tagHelpersRoundTrip() throws Exception {
        String sha256 = hex("SHA-256", "secret");
        String tagged = VoidAuthLegacyHash.tag(VoidAuthLegacyHash.Scheme.SHA256, sha256);
        assertTrue(VoidAuthLegacyHash.isTagged(tagged));
        assertEquals("SHA256", VoidAuthLegacyHash.tagOf(tagged));
        assertEquals(sha256, VoidAuthLegacyHash.untag(tagged));
        assertFalse(VoidAuthLegacyHash.isTagged(sha256));
        assertEquals(sha256, VoidAuthLegacyHash.untag(sha256));
    }
}
