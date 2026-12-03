/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.security.KeyFactory;
import java.security.SecureRandom;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.util.UUID;
import javax.crypto.Cipher;
import org.junit.jupiter.api.Test;

final class VoidAuthIdentityCoordinatorTest {
    @Test void offlineIdentityBeginsUnauthenticatedPasswordSession() {
        var sessions = new VoidAuthSessionStore(Clock.systemUTC(), Duration.ofMinutes(5));
        var coordinator = new VoidAuthIdentityCoordinator(new StubVerifier(false, false), sessions, Clock.systemUTC());
        var start = coordinator.startJava(UUID.randomUUID(), "LocalUser", "192.0.2.1");
        assertEquals(VoidAuthIdentityCoordinator.Decision.OFFLINE_READY, start.decision());
        assertFalse(sessions.isAuthenticated(start.accountUuid()));
    }

    @Test void premiumIdentityRequiresValidMojangSession() throws Exception {
        UUID premiumId = UUID.randomUUID();
        var sessions = new VoidAuthSessionStore(Clock.systemUTC(), Duration.ofMinutes(5));
        var coordinator = new VoidAuthIdentityCoordinator(new StubVerifier(true, true, premiumId), sessions, Clock.systemUTC());
        UUID connection = UUID.randomUUID();
        var start = coordinator.startJava(connection, "PremiumUser", "192.0.2.1");
        assertEquals(VoidAuthIdentityCoordinator.Decision.PREMIUM_CHALLENGE, start.decision());
        assertFalse(sessions.isAuthenticated(premiumId));
        Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsa.init(Cipher.ENCRYPT_MODE, KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(start.publicKey())));
        byte[] secret = new byte[16];
        new SecureRandom().nextBytes(secret);
        assertEquals(VoidAuthIdentityCoordinator.Decision.VERIFIED,
                coordinator.finishPremium(connection, rsa.doFinal(secret), rsa.doFinal(start.verifyToken())));
        assertFalse(sessions.isAuthenticated(premiumId));
        assertEquals(VoidAuthIdentityCoordinator.Decision.DENIED,
                coordinator.finishPremium(connection, rsa.doFinal(secret), rsa.doFinal(start.verifyToken())));
    }

    @Test void forgedPremiumIdentityNeverBeginsSession() throws Exception {
        UUID premiumId = UUID.randomUUID();
        var sessions = new VoidAuthSessionStore(Clock.systemUTC(), Duration.ofMinutes(5));
        var coordinator = new VoidAuthIdentityCoordinator(new StubVerifier(true, false, premiumId), sessions, Clock.systemUTC());
        UUID connection = UUID.randomUUID();
        var start = coordinator.startJava(connection, "PremiumUser", "192.0.2.1");
        Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsa.init(Cipher.ENCRYPT_MODE, KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(start.publicKey())));
        assertEquals(VoidAuthIdentityCoordinator.Decision.DENIED,
                coordinator.finishPremium(connection, rsa.doFinal(new byte[16]), rsa.doFinal(start.verifyToken())));
        assertFalse(sessions.isAuthenticated(premiumId));
    }

    private record StubVerifier(boolean premium, boolean joined, UUID uuid) implements VoidAuthProfileVerifier {
        StubVerifier(boolean premium, boolean joined) { this(premium, joined, UUID.randomUUID()); }
        @Override public Result lookup(String name) {
            return new Result(premium ? Status.PREMIUM : Status.OFFLINE, premium ? uuid : null, name);
        }
        @Override public Result hasJoined(String name, UUID expectedUuid, String hash) {
            return joined ? new Result(Status.VERIFIED, uuid, name) : new Result(Status.INVALID, null, null);
        }
    }
}
