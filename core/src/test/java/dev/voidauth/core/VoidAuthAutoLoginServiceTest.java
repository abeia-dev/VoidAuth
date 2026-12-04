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

final class VoidAuthAutoLoginServiceTest {
    @TempDir Path directory;

    @Test void grantsOneDayForSameIpAndRevokesAfterPasswordChange() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-11-28T00:00:00Z"));
        Clock clock = new Clock() {
            public ZoneId getZone() { return ZoneOffset.UTC; }
            public Clock withZone(ZoneId zone) { return this; }
            public Instant instant() { return now.get(); }
        };
        UUID uuid = UUID.randomUUID();
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("accounts.db"), 1)) {
            var sessions = new VoidAuthSessionStore(clock, Duration.ofMinutes(5));
            var auth = new VoidAuthAuthService(accounts, new VoidAuthPasswordStorage(8192, 1, 1), clock);
            var auto = new VoidAuthAutoLoginService(accounts, sessions, clock, key);
            assertFalse(auto.remember(uuid, "192.0.2.1"));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "AutoPlayer",
                    "first-secret".toCharArray(), "first-secret".toCharArray()));
            assertFalse(auto.remember(uuid, "192.0.2.1"));
            sessions.begin(uuid, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(sessions.authenticate(uuid, "192.0.2.1"));
            var proof = auto.capture(uuid, "192.0.2.1").orElseThrow();
            sessions.disconnect(uuid);
            assertFalse(auto.remember(uuid, "192.0.2.1"));
            assertTrue(auto.remember(proof));
            assertTrue(auto.recordLoginIp(proof));
            assertEquals(java.util.List.of("AutoPlayer"), auto.namesByIp("192.0.2.1"));
            assertFalse(auto.eligible(uuid, "192.0.2.1"));
            sessions.begin(uuid, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(auto.eligible(uuid, "192.0.2.1"));
            assertFalse(auto.eligible(uuid, "192.0.2.2"));
            now.set(now.get().plus(Duration.ofDays(1)).minusMillis(1));
            sessions.begin(uuid, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(auto.eligible(uuid, "192.0.2.1"));
            now.set(now.get().plusMillis(1));
            assertFalse(auto.eligible(uuid, "192.0.2.1"));

            sessions.begin(uuid, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(sessions.authenticate(uuid, "192.0.2.1"));
            assertTrue(auto.remember(uuid, "192.0.2.1"));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.changePassword(uuid,
                    "first-secret".toCharArray(), "second-secret".toCharArray(), "second-secret".toCharArray()));
            assertFalse(auto.eligible(uuid, "192.0.2.1"));
            assertTrue(accounts.trust(uuid).isEmpty());
            assertTrue(auto.remember(uuid, "192.0.2.1"));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.unregister(uuid,
                    "second-secret".toCharArray(), "second-secret".toCharArray()));
            assertTrue(accounts.trust(uuid).isEmpty());
        }
    }

    @Test void grantSurvivesRestartWithoutStoringIpInPlainText() throws Exception {
        Path database = directory.resolve("restart.db");
        UUID uuid = UUID.randomUUID();
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        Clock clock = Clock.fixed(Instant.parse("2026-11-28T00:00:00Z"), ZoneOffset.UTC);
        try (var accounts = VoidAuthAccountStore.sqlite(database, 1)) {
            var sessions = new VoidAuthSessionStore(clock, Duration.ofMinutes(5));
            var auth = new VoidAuthAuthService(accounts, new VoidAuthPasswordStorage(8192, 1, 1), clock);
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "RestartUser",
                    "first-secret".toCharArray(), "first-secret".toCharArray()));
            sessions.begin(uuid, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(sessions.authenticate(uuid, "192.0.2.1"));
            assertTrue(new VoidAuthAutoLoginService(accounts, sessions, clock, key).remember(uuid, "192.0.2.1"));
            assertFalse(new VoidAuthAutoLoginService(accounts, sessions, clock, key).remember(uuid, "192.0.2.2"));
            assertFalse(accounts.trust(uuid).orElseThrow().ipTag().contains("192.0.2.1"));
        }
        try (var accounts = VoidAuthAccountStore.sqlite(database, 1)) {
            var sessions = new VoidAuthSessionStore(clock, Duration.ofMinutes(5));
            sessions.begin(uuid, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(new VoidAuthAutoLoginService(accounts, sessions, clock, key).eligible(uuid, "192.0.2.1"));
            byte[] otherKey = key.clone();
            otherKey[0] ^= 1;
            assertFalse(new VoidAuthAutoLoginService(accounts, sessions, clock, otherKey).eligible(uuid, "192.0.2.1"));
        }
    }

    @Test void premiumSessionsNeverReceiveOrUseOfflineAutoLogin() throws Exception {
        UUID uuid = UUID.randomUUID();
        byte[] key = new byte[32];
        Clock clock = Clock.systemUTC();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("premium.db"), 1)) {
            accounts.insert(new VoidAuthAccount(uuid, "PremiumAuto", "hash", clock.millis()));
            var sessions = new VoidAuthSessionStore(clock, Duration.ofMinutes(5));
            var auto = new VoidAuthAutoLoginService(accounts, sessions, clock, key);
            sessions.begin(uuid, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_PREMIUM);
            assertTrue(sessions.authenticate(uuid, "192.0.2.1"));
            assertFalse(auto.remember(uuid, "192.0.2.1"));
            assertTrue(accounts.trust(uuid).isEmpty());
            assertFalse(auto.eligible(uuid, "192.0.2.1"));
            sessions.begin(uuid, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(sessions.authenticate(uuid, "192.0.2.1"));
            assertTrue(auto.remember(uuid, "192.0.2.1"));
            sessions.begin(uuid, "192.0.2.1", VoidAuthSessionStore.Identity.JAVA_PREMIUM);
            assertFalse(auto.eligible(uuid, "192.0.2.1"));
            accounts.revokeTrust(uuid);
            assertTrue(accounts.trust(uuid).isEmpty());
        }
    }
}
