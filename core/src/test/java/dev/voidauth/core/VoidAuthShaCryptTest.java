package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** Validates the crypt(3) verifier against published reference vectors. */
final class VoidAuthShaCryptTest {

    // Ulrich Drepper's public-domain SHA-crypt specification, "Hello world!" / salt "saltstring".
    private static final String SHA256_VECTOR =
            "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5";
    // FreeBSD lib/libcrypt/crypt-sha512.c test suite.
    private static final String SHA512_VECTOR =
            "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1";
    // glibc crypt-test.c: crypt("Hello world!", "$1$saltstring") == "$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1"
    private static final String MD5_VECTOR = "$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1";

    @Test void verifiesSha256CryptVector() {
        assertTrue(VoidAuthShaCrypt.verify("Hello world!".toCharArray(), SHA256_VECTOR));
        assertFalse(VoidAuthShaCrypt.verify("Hello world?".toCharArray(), SHA256_VECTOR));
    }

    @Test void verifiesSha512CryptVector() {
        assertTrue(VoidAuthShaCrypt.verify("Hello world!".toCharArray(), SHA512_VECTOR));
        assertFalse(VoidAuthShaCrypt.verify("hello world!".toCharArray(), SHA512_VECTOR));
    }

    @Test void verifiesMd5CryptVector() {
        assertTrue(VoidAuthShaCrypt.verify("Hello world!".toCharArray(), MD5_VECTOR));
        // the salt is truncated to 8 characters, so the longer stored salt verifies too
        assertTrue(VoidAuthShaCrypt.verify("Hello world!".toCharArray(),
                "$1$saltstring$YMyguxXMBpd2TEZ.vS/3q1"));
        assertFalse(VoidAuthShaCrypt.verify("Hello world?".toCharArray(), MD5_VECTOR));
    }

    @Test void rejectsMalformedInput() {
        assertFalse(VoidAuthShaCrypt.verify("Hello world!".toCharArray(), "$6$saltstring$"));
        assertFalse(VoidAuthShaCrypt.verify("Hello world!".toCharArray(), "$6$nosuchsaltreally$abc"));
        assertFalse(VoidAuthShaCrypt.verify("".toCharArray(), SHA512_VECTOR));
        assertFalse(VoidAuthShaCrypt.verify("Hello world!".toCharArray(), null));
        assertFalse(VoidAuthShaCrypt.verify(null, SHA512_VECTOR));
    }

    @Test void recognizesOnlySupportedMagic() {
        assertTrue(VoidAuthShaCrypt.isCrypt("$1$abc$def"));
        assertTrue(VoidAuthShaCrypt.isCrypt("$5$abc$def"));
        assertTrue(VoidAuthShaCrypt.isCrypt("$6$rounds=1000$abc$def"));
        assertFalse(VoidAuthShaCrypt.isCrypt("$2a$10$abc"));
        assertFalse(VoidAuthShaCrypt.isCrypt("$argon2id$v=19$m=1,t=1,p=1$AA$BB"));
        assertFalse(VoidAuthShaCrypt.isCrypt("abcdef"));
        assertFalse(VoidAuthShaCrypt.isCrypt(null));
    }
}
