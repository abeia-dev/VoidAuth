/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.*;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthRecoveryServiceTest {
    @TempDir Path directory;

    @Test void enrollmentRequiresLoginAndRecoveryNeverAuthenticates() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-11-28T00:00:00Z"));
        Clock clock = new Clock() {
            public ZoneId getZone() { return ZoneOffset.UTC; }
            public Clock withZone(ZoneId zone) { return this; }
            public Instant instant() { return now.get(); }
        };
        UUID uuid = UUID.randomUUID();
        String address = "192.0.2.1";
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("accounts.db"), 1)) {
            var sessions = new VoidAuthSessionStore(clock, Duration.ofMinutes(5));
            var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
            var auth = new VoidAuthAuthService(accounts, passwords, clock);
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "RecoverUser",
                    "first-secret".toCharArray(), "first-secret".toCharArray()));
            byte[] key = new byte[32];
            new SecureRandom().nextBytes(key);
            var recovery = new VoidAuthRecoveryService(accounts, sessions, passwords,
                    VoidAuthPasswordPolicy.defaults(), new VoidAuthRecoveryCrypto(key, new SecureRandom()),
                    clock, new SecureRandom());
            var autoLogin = new VoidAuthAutoLoginService(accounts, sessions, clock, key);
            assertTrue(recovery.beginEnrollment(uuid).isEmpty());
            sessions.begin(uuid, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(sessions.authenticate(uuid, address));
            var enrollment = recovery.beginEnrollment(uuid).orElseThrow();
            assertFalse(enrollment.toString().contains(enrollment.secret()));
            assertTrue(enrollment.uri().contains(enrollment.secret()));
            byte[] secret = VoidAuthTotp.decodeSecret(enrollment.secret());
            String expectedCode = VoidAuthTotp.code(secret, now.get().getEpochSecond());
            String wrongCode = expectedCode.equals("000000") ? "000001" : "000000";
            assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE,
                    recovery.confirmEnrollment(uuid, wrongCode.toCharArray(), address));
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                    recovery.confirmEnrollment(uuid, expectedCode.toCharArray(), address));
            assertTrue(autoLogin.remember(uuid, address));
            sessions.disconnect(uuid);
            sessions.begin(uuid, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            now.set(now.get().plusSeconds(30));
            char[] code = VoidAuthTotp.code(secret, now.get().getEpochSecond()).toCharArray();
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS, recovery.recover(uuid, code,
                    "second-secret".toCharArray(), "second-secret".toCharArray(), address));
            assertFalse(autoLogin.eligible(uuid, address));
            assertFalse(sessions.isAuthenticated(uuid));
            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD, auth.login(uuid, "first-secret".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.login(uuid, "second-secret".toCharArray()));
            assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE, recovery.recover(uuid, code,
                    "third-secret".toCharArray(), "third-secret".toCharArray(), address));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.unregister(uuid,
                    "second-secret".toCharArray(), "second-secret".toCharArray()));
            assertTrue(accounts.recovery(uuid).isEmpty());
        }
    }
}
