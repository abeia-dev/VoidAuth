/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.security.KeyFactory;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.Cipher;
import org.junit.jupiter.api.Test;

final class VoidAuthLoginChallengeTest {
    @Test void acceptsOnlyOneValidEncryptedResponse() throws Exception {
        var challenge = new VoidAuthLoginChallenge(Clock.systemUTC());
        var publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(challenge.publicKey()));
        Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsa.init(Cipher.ENCRYPT_MODE, publicKey);
        byte[] secret = new byte[16];
        new java.security.SecureRandom().nextBytes(secret);
        byte[] encryptedSecret = rsa.doFinal(secret);
        byte[] encryptedToken = rsa.doFinal(challenge.verifyToken());
        UUID uuid = UUID.randomUUID();
        AtomicInteger calls = new AtomicInteger();
        VoidAuthProfileVerifier verifier = new VoidAuthProfileVerifier() {
            @Override public Result lookup(String name) { throw new AssertionError(); }
            @Override public Result hasJoined(String name, UUID expectedUuid, String hash) {
                calls.incrementAndGet();
                assertEquals("Notch", name);
                assertEquals(uuid, expectedUuid);
                assertEquals(VoidAuthServerIdHash.compute("", secret, publicKey), hash);
                return new Result(Status.VERIFIED, uuid, name);
            }
        };
        assertEquals(VoidAuthProfileVerifier.Status.VERIFIED,
                challenge.verifyResponse(encryptedSecret, encryptedToken, "Notch", uuid, verifier).status());
        assertEquals(VoidAuthProfileVerifier.Status.INVALID,
                challenge.verifyResponse(encryptedSecret, encryptedToken, "Notch", uuid, verifier).status());
        assertEquals(1, calls.get());
    }

    @Test void refusesWrongTokenBeforeMojangCheck() throws Exception {
        var challenge = new VoidAuthLoginChallenge(Clock.systemUTC());
        var publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(challenge.publicKey()));
        Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsa.init(Cipher.ENCRYPT_MODE, publicKey);
        byte[] secret = new byte[16];
        byte[] wrongToken = new byte[16];
        VoidAuthProfileVerifier neverCall = new VoidAuthProfileVerifier() {
            @Override public Result lookup(String name) { throw new AssertionError(); }
            @Override public Result hasJoined(String name, UUID uuid, String hash) { throw new AssertionError(); }
        };
        assertEquals(VoidAuthProfileVerifier.Status.INVALID,
                challenge.verifyResponse(rsa.doFinal(secret), rsa.doFinal(wrongToken),
                        "Notch", UUID.randomUUID(), neverCall).status());
    }

    @Test void exposesOneValidatedSecretForTransportEncryption() throws Exception {
        var challenge = new VoidAuthLoginChallenge(Clock.systemUTC());
        var publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(challenge.publicKey()));
        Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsa.init(Cipher.ENCRYPT_MODE, publicKey);
        byte[] secret = new byte[16];
        new java.security.SecureRandom().nextBytes(secret);
        byte[] encryptedSecret = rsa.doFinal(secret);
        byte[] encryptedToken = rsa.doFinal(challenge.verifyToken());
        try (var opened = challenge.openResponse(encryptedSecret, encryptedToken).orElseThrow()) {
            assertArrayEquals(secret, opened.sharedSecret());
            assertEquals(VoidAuthServerIdHash.compute("", secret, publicKey), opened.serverHash());
        }
        assertTrue(challenge.openResponse(encryptedSecret, encryptedToken).isEmpty());
        var wrong = new VoidAuthLoginChallenge(Clock.systemUTC());
        assertTrue(wrong.openResponse(encryptedSecret, encryptedToken).isEmpty());
    }
}
