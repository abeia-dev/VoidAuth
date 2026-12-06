package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.*;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthRecoveryCancelTest {
    @TempDir Path directory;

    private static Clock movableClock(AtomicReference<Instant> now) {
        return new Clock() {
            public ZoneId getZone() { return ZoneOffset.UTC; }
            public Clock withZone(ZoneId zone) { return this; }
            public Instant instant() { return now.get(); }
        };
    }

    private record Fixture(VoidAuthRecoveryService recovery, VoidAuthAuthService auth,
            VoidAuthAccountStore accounts, VoidAuthSessionStore sessions) implements AutoCloseable {
        @Override public void close() {
            accounts.close();
        }
    }

    private Fixture fixture(AtomicReference<Instant> now) throws Exception {
        Clock clock = movableClock(now);
        var accounts = VoidAuthAccountStore.sqlite(directory.resolve("accounts.db"), 1);
        var sessions = new VoidAuthSessionStore(clock, Duration.ofMinutes(5));
        var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
        var auth = new VoidAuthAuthService(accounts, passwords, clock);
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        var recovery = new VoidAuthRecoveryService(accounts, sessions, passwords,
                VoidAuthPasswordPolicy.defaults(), new VoidAuthRecoveryCrypto(key, new SecureRandom()),
                clock, new SecureRandom());
        return new Fixture(recovery, auth, accounts, sessions);
    }

    @Test void cancelRemovesPendingStateAndRegistersNothing() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID uuid = UUID.randomUUID();
        String address = "192.0.2.7";
        try (Fixture fixture = fixture(now)) {
            assertEquals(VoidAuthAuthService.Result.SUCCESS, fixture.auth().register(uuid, "CancelUser",
                    "long-password".toCharArray(), "long-password".toCharArray()));
            fixture.sessions().begin(uuid, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(fixture.sessions().authenticate(uuid, address));
            var enrollment = fixture.recovery().beginEnrollment(uuid).orElseThrow();
            assertTrue(fixture.recovery().hasPendingEnrollment(uuid));
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                    fixture.recovery().cancelEnrollment(uuid));
            assertFalse(fixture.recovery().hasPendingEnrollment(uuid));
            assertEquals(VoidAuthRecoveryService.Result.NO_PENDING_SETUP,
                    fixture.recovery().confirmEnrollment(uuid, "000000".toCharArray(), address));
            assertTrue(fixture.accounts().recovery(uuid).isEmpty());
            assertFalse(enrollment.toString().contains(enrollment.secret()));
        }
    }

    @Test void cancelWithoutPendingSetupIsANoOp() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID uuid = UUID.randomUUID();
        String address = "192.0.2.7";
        try (Fixture fixture = fixture(now)) {
            assertEquals(VoidAuthAuthService.Result.SUCCESS, fixture.auth().register(uuid, "CancelUser2",
                    "long-password".toCharArray(), "long-password".toCharArray()));
            fixture.sessions().begin(uuid, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(fixture.sessions().authenticate(uuid, address));
            assertFalse(fixture.recovery().hasPendingEnrollment(uuid));
            assertEquals(VoidAuthRecoveryService.Result.NO_PENDING_SETUP,
                    fixture.recovery().cancelEnrollment(uuid));
            assertTrue(fixture.accounts().recovery(uuid).isEmpty());
        }
    }

    @Test void cancelFreesThePlayerForAFreshEnrollment() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID uuid = UUID.randomUUID();
        String address = "192.0.2.7";
        try (Fixture fixture = fixture(now)) {
            assertEquals(VoidAuthAuthService.Result.SUCCESS, fixture.auth().register(uuid, "CancelUser3",
                    "long-password".toCharArray(), "long-password".toCharArray()));
            fixture.sessions().begin(uuid, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(fixture.sessions().authenticate(uuid, address));
            var first = fixture.recovery().beginEnrollment(uuid).orElseThrow();
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                    fixture.recovery().cancelEnrollment(uuid));
            var second = fixture.recovery().beginEnrollment(uuid).orElseThrow();
            assertTrue(fixture.recovery().hasPendingEnrollment(uuid));
            assertNotEquals(first.secret(), second.secret());
            byte[] secret = VoidAuthTotp.decodeSecret(second.secret());
            String code = VoidAuthTotp.code(secret, now.get().getEpochSecond());
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS, fixture.recovery().confirmEnrollment(
                    uuid, code.toCharArray(), address));
            assertTrue(fixture.accounts().recovery(uuid).isPresent());
        }
    }

    @Test void expiredSetupIsReleasedAndStillCancellable() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID uuid = UUID.randomUUID();
        String address = "192.0.2.7";
        try (Fixture fixture = fixture(now)) {
            assertEquals(VoidAuthAuthService.Result.SUCCESS, fixture.auth().register(uuid, "CancelUser4",
                    "long-password".toCharArray(), "long-password".toCharArray()));
            fixture.sessions().begin(uuid, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(fixture.sessions().authenticate(uuid, address));
            assertNotNull(fixture.recovery().beginEnrollment(uuid).orElseThrow());
            now.set(now.get().plus(Duration.ofMinutes(6)));
            assertFalse(fixture.recovery().hasPendingEnrollment(uuid));
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                    fixture.recovery().cancelEnrollment(uuid));
            assertFalse(fixture.recovery().hasPendingEnrollment(uuid));
            assertEquals(VoidAuthRecoveryService.Result.NO_PENDING_SETUP,
                    fixture.recovery().confirmEnrollment(uuid, "000000".toCharArray(), address));
        }
    }
}
