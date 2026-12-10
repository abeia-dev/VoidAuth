package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** Detection is marker/structure-based, never length-only, and never trims the input. */
final class VoidAuthHashFormatTest {

    private static String hex(int chars) {
        return "ab".repeat(chars / 2);
    }

    @Test void detectsArgon2VariantsByMarker() {
        assertEquals(VoidAuthHashFormat.ARGON2ID,
                VoidAuthHashFormat.detect("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$hash").format());
        assertEquals(VoidAuthHashFormat.ARGON2I,
                VoidAuthHashFormat.detect("$argon2i$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$hash").format());
        assertEquals(VoidAuthHashFormat.ARGON2D,
                VoidAuthHashFormat.detect("$argon2d$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$hash").format());
        assertEquals(VoidAuthHashFormat.ARGON2_OTHER,
                VoidAuthHashFormat.detect("$argon2x$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$hash").format());
    }

    @Test void detectsBcryptVariants() {
        String body = "$2a$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
        assertEquals(VoidAuthHashFormat.BCRYPT, VoidAuthHashFormat.detect(body).format());
        assertEquals(VoidAuthHashFormat.BCRYPT, VoidAuthHashFormat.detect(body.replace("$2a$", "$2b$")).format());
        assertEquals(VoidAuthHashFormat.BCRYPT, VoidAuthHashFormat.detect(body.replace("$2a$", "$2y$")).format());
        assertEquals(VoidAuthHashFormat.BCRYPT, VoidAuthHashFormat.detect(body.replace("$2a$", "$2$")).format());
        assertEquals(VoidAuthHashFormat.BCRYPT_X, VoidAuthHashFormat.detect(body.replace("$2a$", "$2x$")).format());
    }

    @Test void detectsPbkdf2Families() {
        assertEquals(VoidAuthHashFormat.PBKDF2_BASE64,
                VoidAuthHashFormat.detect("pbkdf2$120000$QUJD$REVG").format());
        assertEquals(VoidAuthHashFormat.PBKDF2_AUTHME_SHA256,
                VoidAuthHashFormat.detect("$pbkdf2-sha256$1000$salt$hash").format());
        assertEquals(VoidAuthHashFormat.PBKDF2_AUTHME_SHA256,
                VoidAuthHashFormat.detect("$pbkdf2$1000$AAAA$BBBB").format());
        assertEquals(VoidAuthHashFormat.PBKDF2_AUTHME_SHA512,
                VoidAuthHashFormat.detect("$pbkdf2-sha512$1000$salt$hash").format());
        assertEquals(VoidAuthHashFormat.PBKDF2_AUTHME_SHA1,
                VoidAuthHashFormat.detect("$pbkdf2-sha1$1000$salt$hash").format());
        // the pbkdf2_<alg>$ prefix is genuinely ambiguous: hex (AuthMe Pbkdf2) vs base64 (Django)
        VoidAuthHashFormat.Detection django = VoidAuthHashFormat.detect("pbkdf2_sha256$1000$salt$AAAA");
        assertEquals(VoidAuthHashFormat.PBKDF2_DJANGO_SHA256, django.format());
        assertEquals(VoidAuthHashFormat.Confidence.PREFIX, django.confidence());
        assertFalse(django.ambiguities().isEmpty());
        assertEquals(VoidAuthHashFormat.PBKDF2_DJANGO_SHA512,
                VoidAuthHashFormat.detect("pbkdf2_sha512$1000$salt$AAAA").format());
        assertEquals(VoidAuthHashFormat.PBKDF2_DJANGO_SHA1,
                VoidAuthHashFormat.detect("pbkdf2_sha1$1000$salt$AAAA").format());
    }

    @Test void detectsSimpleDigestsAndCrypt() {
        assertEquals(VoidAuthHashFormat.AUTHME_SHA256,
                VoidAuthHashFormat.detect("$SHA$somesalt$" + hex(64)).format());
        assertEquals(VoidAuthHashFormat.SHA_CRYPT,
                VoidAuthHashFormat.detect("$6$rounds=1000$salt$hash").format());
        assertEquals(VoidAuthHashFormat.SHA_CRYPT, VoidAuthHashFormat.detect("$5$salt$hash").format());
        assertEquals(VoidAuthHashFormat.SHA_CRYPT, VoidAuthHashFormat.detect("$1$salt$hash").format());
        assertEquals(VoidAuthHashFormat.SHA256,
                VoidAuthHashFormat.detect("$SHA256$" + hex(64)).format());
        assertEquals(VoidAuthHashFormat.SHA512,
                VoidAuthHashFormat.detect("$SHA512$" + hex(128)).format());
        assertEquals(VoidAuthHashFormat.MD5, VoidAuthHashFormat.detect("$MD5$" + hex(32)).format());
        // prefixed marker with a non-hex payload is NOT a hash
        assertEquals(VoidAuthHashFormat.UNKNOWN, VoidAuthHashFormat.detect("$SHA256$not-hex!").format());
        assertEquals(VoidAuthHashFormat.UNKNOWN, VoidAuthHashFormat.detect("$MD5$xyz").format());
    }

    @Test void bareHexIsHeuristicNotProof() {
        VoidAuthHashFormat.Detection sha256 = VoidAuthHashFormat.detect(hex(64));
        assertEquals(VoidAuthHashFormat.SHA256, sha256.format());
        assertEquals(VoidAuthHashFormat.Confidence.HEURISTIC, sha256.confidence());
        assertFalse(sha256.ambiguities().isEmpty());
        assertEquals(VoidAuthHashFormat.SHA512, VoidAuthHashFormat.detect(hex(128)).format());
        assertEquals(VoidAuthHashFormat.MD5, VoidAuthHashFormat.detect(hex(32)).format());
        // uppercase hex is still hex
        assertEquals(VoidAuthHashFormat.SHA256, VoidAuthHashFormat.detect(hex(64).toUpperCase()).format());
    }

    @Test void unknownIsNeverPlaintext() {
        assertEquals(VoidAuthHashFormat.UNKNOWN, VoidAuthHashFormat.detect("hello world").format());
        assertEquals(VoidAuthHashFormat.UNKNOWN, VoidAuthHashFormat.detect("plain-pass").format());
        assertEquals(VoidAuthHashFormat.UNKNOWN, VoidAuthHashFormat.detect(null).format());
        assertEquals(VoidAuthHashFormat.UNKNOWN, VoidAuthHashFormat.detect("").format());
        assertFalse(VoidAuthHashFormat.detect("plain-pass").isRecognizedHash());
    }

    @Test void detectionNeverTrimsInput() {
        // a plaintext password may legitimately have surrounding whitespace: bytes are preserved
        assertEquals(VoidAuthHashFormat.UNKNOWN, VoidAuthHashFormat.detect(" " + hex(64)).format());
        assertEquals(VoidAuthHashFormat.UNKNOWN, VoidAuthHashFormat.detect(hex(64) + " ").format());
        assertEquals(VoidAuthHashFormat.UNKNOWN, VoidAuthHashFormat.detect("  $2a$04$abc").format());
        VoidAuthHashFormat.Detection plain = VoidAuthHashFormat.Detection.explicitPlaintext(" pad ");
        assertEquals(VoidAuthHashFormat.PLAINTEXT, plain.format());
        assertEquals(" pad ", plain.payload());
    }

    @Test void storageTagsMatchLegacySchemeTags() {
        assertNull(VoidAuthHashFormat.ARGON2ID.storageTag());
        assertEquals("BCRYPT", VoidAuthHashFormat.BCRYPT.storageTag());
        assertEquals("BCRYPT-X", VoidAuthHashFormat.BCRYPT_X.storageTag());
        assertEquals("PBKDF2-BASE64", VoidAuthHashFormat.PBKDF2_BASE64.storageTag());
        assertEquals("PBKDF2-SHA256", VoidAuthHashFormat.PBKDF2_AUTHME_SHA256.storageTag());
        assertEquals("PBKDF2-SHA256", VoidAuthHashFormat.PBKDF2_DJANGO_SHA256.storageTag());
        assertEquals("PBKDF2-SHA512", VoidAuthHashFormat.PBKDF2_DJANGO_SHA512.storageTag());
        assertEquals("SHA256", VoidAuthHashFormat.SHA256.storageTag());
        assertEquals("SHA512", VoidAuthHashFormat.SHA512.storageTag());
        assertEquals("MD5", VoidAuthHashFormat.MD5.storageTag());
        assertEquals("AUTHME-SHA256", VoidAuthHashFormat.AUTHME_SHA256.storageTag());
        assertEquals("SHA-CRYPT", VoidAuthHashFormat.SHA_CRYPT.storageTag());
        assertEquals("ARGON2I", VoidAuthHashFormat.ARGON2I.storageTag());
        assertEquals("ARGON2D", VoidAuthHashFormat.ARGON2D.storageTag());
        assertEquals("ARGON2-OTHER", VoidAuthHashFormat.ARGON2_OTHER.storageTag());
        assertNull(VoidAuthHashFormat.PLAINTEXT.storageTag());
        assertNull(VoidAuthHashFormat.UNKNOWN.storageTag());
        // every non-null tag must round-trip through the legacy Scheme tags
        for (VoidAuthHashFormat format : VoidAuthHashFormat.values()) {
            String tag = format.storageTag();
            if (tag != null) {
                assertEquals(tag, VoidAuthLegacyHash.Scheme.fromTag(tag).tag(),
                        "tag must exist in VoidAuthLegacyHash.Scheme: " + tag);
            }
        }
    }

    @Test void verifiableFlags() {
        assertTrue(VoidAuthHashFormat.ARGON2ID.verifiable());
        assertTrue(VoidAuthHashFormat.BCRYPT.verifiable());
        assertTrue(VoidAuthHashFormat.BCRYPT_X.verifiable());
        assertTrue(VoidAuthHashFormat.PBKDF2_BASE64.verifiable());
        assertTrue(VoidAuthHashFormat.PBKDF2_DJANGO_SHA256.verifiable());
        assertTrue(VoidAuthHashFormat.SHA_CRYPT.verifiable());
        assertFalse(VoidAuthHashFormat.ARGON2I.verifiable());
        assertFalse(VoidAuthHashFormat.ARGON2D.verifiable());
        assertFalse(VoidAuthHashFormat.ARGON2_OTHER.verifiable());
        assertFalse(VoidAuthHashFormat.PLAINTEXT.verifiable());
        assertFalse(VoidAuthHashFormat.UNKNOWN.verifiable());
    }
}
