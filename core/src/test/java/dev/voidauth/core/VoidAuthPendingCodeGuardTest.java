package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The chat restriction follows only the player's pending enrollment. */
final class VoidAuthPendingCodeGuardTest {
    @TempDir Path directory;
    private VoidAuthAccountStore accounts;

    @AfterEach void closeAccounts() {
        if (accounts != null) accounts.close();
    }

    private static Clock movableClock(AtomicReference<Instant> now) {
        return new Clock() {
            public ZoneId getZone() { return ZoneOffset.UTC; }
            public Clock withZone(ZoneId zone) { return this; }
            public Instant instant() { return now.get(); }
        };
    }

    private VoidAuthRecoveryService recoveryService(AtomicReference<Instant> now, UUID uuid)
            throws Exception {
        Clock clock = movableClock(now);
        accounts = VoidAuthAccountStore.sqlite(directory.resolve("accounts.db"), 1);
        var sessions = new VoidAuthSessionStore(clock, Duration.ofMinutes(5));
        var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
        var auth = new VoidAuthAuthService(accounts, passwords, clock);
        assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "GuardUser",
                "long-password".toCharArray(), "long-password".toCharArray()));
        sessions.begin(uuid, "192.0.2.7", VoidAuthSessionStore.Identity.JAVA_OFFLINE);
        assertTrue(sessions.authenticate(uuid, "192.0.2.7"));
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return new VoidAuthRecoveryService(accounts, sessions, passwords,
                VoidAuthPasswordPolicy.defaults(), new VoidAuthRecoveryCrypto(key, new SecureRandom()),
                clock, new SecureRandom());
    }

    @Test void pendingEnrollmentBlocksChatUntilTheCodeIsConfirmed() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID uuid = UUID.randomUUID();
        VoidAuthRecoveryService recovery = recoveryService(now, uuid);
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid));
        var enrollment = recovery.beginEnrollment(uuid).orElseThrow();
        assertTrue(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid));
        String code = VoidAuthTotp.code(VoidAuthTotp.decodeSecret(enrollment.secret()), now.get().getEpochSecond());
        String wrongCode = code.equals("000000") ? "000001" : "000000";
        assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE,
                recovery.confirmEnrollment(uuid, wrongCode.toCharArray(), "192.0.2.7"));
        assertTrue(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid));
        assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                recovery.confirmEnrollment(uuid, code.toCharArray(), "192.0.2.7"));
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid));
    }

    @Test void otherPlayersAreNeverBlockedWhileOneEnrolls() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID enrolling = UUID.randomUUID();
        VoidAuthRecoveryService recovery = recoveryService(now, enrolling);
        assertNotNull(recovery.beginEnrollment(enrolling).orElse(null));
        UUID bystander = UUID.randomUUID();
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, bystander));
    }

    @Test void cancelLiftsTheRestriction() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID uuid = UUID.randomUUID();
        VoidAuthRecoveryService recovery = recoveryService(now, uuid);
        assertNotNull(recovery.beginEnrollment(uuid).orElse(null));
        assertEquals(VoidAuthRecoveryService.Result.SUCCESS, recovery.cancelEnrollment(uuid));
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid));
    }

    @Test void expiryLiftsTheRestriction() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID uuid = UUID.randomUUID();
        VoidAuthRecoveryService recovery = recoveryService(now, uuid);
        assertNotNull(recovery.beginEnrollment(uuid).orElse(null));
        assertTrue(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid));
        now.set(now.get().plus(Duration.ofMinutes(6)));
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid));
    }

    @Test void nullRecoveryOrNullPlayerNeverBlocks() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID uuid = UUID.randomUUID();
        VoidAuthRecoveryService recovery = recoveryService(now, uuid);
        assertNotNull(recovery.beginEnrollment(uuid).orElse(null));
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(null, uuid));
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, null));
    }
}
