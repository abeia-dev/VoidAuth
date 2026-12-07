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

/** The chat guard must catch every shape a leaked TOTP code can take, and only while pending. */
final class VoidAuthPendingCodeGuardTest {
    @TempDir Path directory;
    private VoidAuthAccountStore accounts;

    @AfterEach void closeAccounts() {
        if (accounts != null) accounts.close();
    }

    @Test void plainSixDigitCodeIsDetected() {
        assertTrue(VoidAuthPendingCodeGuard.containsTotpLikeCode("482913"));
    }

    @Test void spaceGroupedCodeIsDetected() {
        assertTrue(VoidAuthPendingCodeGuard.containsTotpLikeCode("482 913"));
        assertTrue(VoidAuthPendingCodeGuard.containsTotpLikeCode("48 29 13"));
        assertTrue(VoidAuthPendingCodeGuard.containsTotpLikeCode("1 2 3 4 5 6"));
    }

    @Test void codeEmbeddedInTextIsDetected() {
        assertTrue(VoidAuthPendingCodeGuard.containsTotpLikeCode("meu código é482913"));
        assertTrue(VoidAuthPendingCodeGuard.containsTotpLikeCode("código482913 ok"));
        assertTrue(VoidAuthPendingCodeGuard.containsTotpLikeCode("o código é 482 913, confirma"));
        assertTrue(VoidAuthPendingCodeGuard.containsTotpLikeCode("  482913  "));
    }

    @Test void longerDigitRunsAreDetected() {
        assertTrue(VoidAuthPendingCodeGuard.containsTotpLikeCode("1234567890"));
        assertTrue(VoidAuthPendingCodeGuard.containsTotpLikeCode("1234567"));
        assertTrue(VoidAuthPendingCodeGuard.containsTotpLikeCode("123456 789012"));
        assertTrue(VoidAuthPendingCodeGuard.containsTotpLikeCode("call 11 99999 9999"));
    }

    @Test void ordinaryChatIsNotDetected() {
        assertFalse(VoidAuthPendingCodeGuard.containsTotpLikeCode("hello"));
        assertFalse(VoidAuthPendingCodeGuard.containsTotpLikeCode("2fa"));
        assertFalse(VoidAuthPendingCodeGuard.containsTotpLikeCode("/2fa"));
        assertFalse(VoidAuthPendingCodeGuard.containsTotpLikeCode("12345"));
        assertFalse(VoidAuthPendingCodeGuard.containsTotpLikeCode("12 345"));
        assertFalse(VoidAuthPendingCodeGuard.containsTotpLikeCode("12 x 34 = 408"));
        assertFalse(VoidAuthPendingCodeGuard.containsTotpLikeCode("2020-12-07"));
        assertFalse(VoidAuthPendingCodeGuard.containsTotpLikeCode("score was 3-2, then 5-1"));
    }

    @Test void emptyBlankAndNullAreNotDetected() {
        assertFalse(VoidAuthPendingCodeGuard.containsTotpLikeCode(""));
        assertFalse(VoidAuthPendingCodeGuard.containsTotpLikeCode("   "));
        assertFalse(VoidAuthPendingCodeGuard.containsTotpLikeCode(null));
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

    @Test void pendingEnrollmentBlocksCodeLikeChatOnly() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID uuid = UUID.randomUUID();
        VoidAuthRecoveryService recovery = recoveryService(now, uuid);
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid, "482913"));
        assertNotNull(recovery.beginEnrollment(uuid).orElse(null));
        assertTrue(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid, "482913"));
        assertTrue(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid, "meu código é 482 913"));
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid, "hello world"));
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid, null));
    }

    @Test void otherPlayersAreNeverBlockedWhileOneEnrolls() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID enrolling = UUID.randomUUID();
        VoidAuthRecoveryService recovery = recoveryService(now, enrolling);
        assertNotNull(recovery.beginEnrollment(enrolling).orElse(null));
        UUID bystander = UUID.randomUUID();
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, bystander, "482913"));
    }

    @Test void cancelLiftsTheRestriction() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID uuid = UUID.randomUUID();
        VoidAuthRecoveryService recovery = recoveryService(now, uuid);
        assertNotNull(recovery.beginEnrollment(uuid).orElse(null));
        assertEquals(VoidAuthRecoveryService.Result.SUCCESS, recovery.cancelEnrollment(uuid));
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid, "482913"));
    }

    @Test void expiryLiftsTheRestriction() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID uuid = UUID.randomUUID();
        VoidAuthRecoveryService recovery = recoveryService(now, uuid);
        assertNotNull(recovery.beginEnrollment(uuid).orElse(null));
        assertTrue(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid, "482913"));
        now.set(now.get().plus(Duration.ofMinutes(6)));
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid, "482913"));
    }

    @Test void nullRecoveryOrNullPlayerNeverBlocks() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
        UUID uuid = UUID.randomUUID();
        VoidAuthRecoveryService recovery = recoveryService(now, uuid);
        assertNotNull(recovery.beginEnrollment(uuid).orElse(null));
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(null, uuid, "482913"));
        assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, null, "482913"));
    }
}
