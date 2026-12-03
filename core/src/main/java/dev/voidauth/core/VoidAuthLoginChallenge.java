/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.crypto.Cipher;

/** One-use encryption challenge for a premium Java login connection. */
public final class VoidAuthLoginChallenge {
    private final KeyPair keys;
    private final byte[] token = new byte[16];
    private final long expiresAt;
    private final Clock clock;
    private final AtomicBoolean consumed = new AtomicBoolean();

    public VoidAuthLoginChallenge(Clock clock) throws GeneralSecurityException {
        this.clock = clock;
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024, new SecureRandom());
        keys = generator.generateKeyPair();
        new SecureRandom().nextBytes(token);
        expiresAt = clock.millis() + Duration.ofSeconds(15).toMillis();
    }

    public byte[] publicKey() { return keys.getPublic().getEncoded(); }
    public byte[] verifyToken() { return token.clone(); }

    /** A validated response; the caller must close it after installing transport encryption. */
    public static final class OpenedResponse implements AutoCloseable {
        private final byte[] secret;
        private final String serverHash;

        private OpenedResponse(byte[] secret, String serverHash) {
            this.secret = secret;
            this.serverHash = serverHash;
        }

        public byte[] sharedSecret() { return secret.clone(); }
        public String serverHash() { return serverHash; }
        @Override public void close() { Arrays.fill(secret, (byte) 0); }
    }

    /** Decrypt synchronously so the caller can enable AES before reading another client packet. */
    public Optional<OpenedResponse> openResponse(byte[] encryptedSecret, byte[] encryptedToken) {
        if (!consumed.compareAndSet(false, true) || clock.millis() >= expiresAt
                || encryptedSecret == null || encryptedToken == null
                || encryptedSecret.length > 256 || encryptedToken.length > 256) return Optional.empty();
        byte[] secret = null;
        byte[] responseToken = null;
        try {
            Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            rsa.init(Cipher.DECRYPT_MODE, keys.getPrivate());
            secret = rsa.doFinal(encryptedSecret);
            responseToken = rsa.doFinal(encryptedToken);
            if (secret.length != 16 || !MessageDigest.isEqual(token, responseToken)) return Optional.empty();
            String hash = VoidAuthServerIdHash.compute("", secret, keys.getPublic());
            byte[] openedSecret = secret;
            secret = null;
            return Optional.of(new OpenedResponse(openedSecret, hash));
        } catch (GeneralSecurityException ex) {
            return Optional.empty();
        } finally {
            if (secret != null) Arrays.fill(secret, (byte) 0);
            if (responseToken != null) Arrays.fill(responseToken, (byte) 0);
        }
    }

    public VoidAuthProfileVerifier.Result verifyResponse(byte[] encryptedSecret, byte[] encryptedToken,
            String name, UUID expectedUuid, VoidAuthProfileVerifier verifier) {
        var opened = openResponse(encryptedSecret, encryptedToken);
        if (opened.isEmpty())
            return new VoidAuthProfileVerifier.Result(VoidAuthProfileVerifier.Status.INVALID, null, null);
        try (OpenedResponse response = opened.get()) {
            return verifier.hasJoined(name, expectedUuid, response.serverHash());
        }
    }
}
