package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import dev.voidauth.api.VoidAuthApi;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.*;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthStableAccountSessionTest {
    @TempDir Path directory;

    @Test void oneAccountRetainsPasswordRecoveryAndTrustAcrossTwoVerifiedIds() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-11-28T00:00:00Z"));
        Clock clock = new Clock() {
            public ZoneId getZone() { return ZoneOffset.UTC; }
            public Clock withZone(ZoneId zone) { return this; }
            public Instant instant() { return now.get(); }
        };
        UUID offlineId = UUID.randomUUID();
        UUID accountId = offlineId;
        UUID premiumId = UUID.randomUUID();
        String address = "192.0.2.1";
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("alias.db"), 1)) {
            var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
            var auth = new VoidAuthAuthService(accounts, passwords, clock);
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(accountId, "LinkedPlayer",
                    "first-secret".toCharArray(), "first-secret".toCharArray(),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE));
            // Anti-conflict: the linked premium identity joins via the holder's
            // staged claim completed by the proved re-login (resolve), which is
            // exactly the session shape exercised below.
            assertTrue(accounts.stagePremiumClaim(accountId, premiumId, "LinkedPlayer",
                    clock.millis() + 600_000L));
            assertEquals(accountId, new VoidAuthPremiumAccountService(accounts, clock)
                    .resolve(premiumId, "LinkedPlayer").accountUuid());
            var sessions = new VoidAuthSessionStore(clock, Duration.ofMinutes(5));
            var api = new VoidAuthApi(accounts, sessions);
            var recovery = new VoidAuthRecoveryService(accounts, sessions, passwords,
                    VoidAuthPasswordPolicy.defaults(), new VoidAuthRecoveryCrypto(key, new SecureRandom()),
                    clock, new SecureRandom());
            var auto = new VoidAuthAutoLoginService(accounts, sessions, clock, key);

            sessions.begin(premiumId, accountId, address, VoidAuthSessionStore.Identity.JAVA_PREMIUM);
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.login(accountId, "first-secret".toCharArray()));
            assertTrue(sessions.authenticate(premiumId, address));
            assertEquals(accountId, api.getAccount(premiumId).orElseThrow().uuid());
            var enrollment = recovery.beginEnrollment(premiumId).orElseThrow();
            byte[] secret = VoidAuthTotp.decodeSecret(enrollment.secret());
            String firstCode = VoidAuthTotp.code(secret, now.get().getEpochSecond());
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                    recovery.confirmEnrollment(premiumId, firstCode.toCharArray(), address));
            assertTrue(accounts.recovery(accountId).isPresent());
            assertFalse(auto.remember(premiumId, address));
            sessions.disconnect(premiumId);

            sessions.begin(offlineId, accountId, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.login(accountId, "first-secret".toCharArray()));
            assertTrue(sessions.authenticate(offlineId, address));
            assertTrue(auto.remember(offlineId, address));
            assertTrue(accounts.trust(accountId).isPresent());
            sessions.disconnect(offlineId);
            sessions.begin(offlineId, accountId, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(auto.eligible(offlineId, address));
            now.set(now.get().plusSeconds(30));
            String secondCode = VoidAuthTotp.code(secret, now.get().getEpochSecond());
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS, recovery.recover(offlineId,
                    secondCode.toCharArray(), "second-secret".toCharArray(),
                    "second-secret".toCharArray(), address));
            assertFalse(auto.eligible(offlineId, address));
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.login(accountId, "second-secret".toCharArray()));
            assertFalse(sessions.isAuthenticated(offlineId));
        }
    }
}
