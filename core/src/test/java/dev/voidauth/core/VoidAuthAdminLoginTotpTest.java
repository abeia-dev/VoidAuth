package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.*;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Admin login TOTP is a separate enrollment from password recovery: codes are
 * single-use per enrollment and neither secret can stand in for the other.
 */
final class VoidAuthAdminLoginTotpTest {
    @TempDir Path directory;

    @Test void adminEnrollmentAndLoginCodesAreSeparateAndSingleUse() throws Exception {
        var now = new AtomicReference<>(Instant.parse("2026-11-28T00:00:00Z"));
        Clock clock = new Clock() {
            public ZoneId getZone() { return ZoneOffset.UTC; }
            public Clock withZone(ZoneId zone) { return this; }
            public Instant instant() { return now.get(); }
        };
        UUID uuid = UUID.randomUUID();
        String address = "192.0.2.1";
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("admin-totp.db"), 1)) {
            var sessions = new VoidAuthSessionStore(clock, Duration.ofMinutes(5));
            var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
            var auth = new VoidAuthAuthService(accounts, passwords, clock);
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "AdminUser",
                    "admin-secret".toCharArray(), "admin-secret".toCharArray()));
            byte[] key = new byte[32];
            new SecureRandom().nextBytes(key);
            var recovery = new VoidAuthRecoveryService(accounts, sessions, passwords,
                    VoidAuthPasswordPolicy.defaults(), new VoidAuthRecoveryCrypto(key, new SecureRandom()),
                    clock, new SecureRandom());

            // Enrollment needs an authenticated session, like recovery setup.
            assertTrue(recovery.beginAdminEnrollment(uuid, "VoidAuth").isEmpty());
            sessions.begin(uuid, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            assertTrue(sessions.authenticate(uuid, address));
            var enrollment = recovery.beginAdminEnrollment(uuid, "VoidAuth").orElseThrow();
            assertTrue(enrollment.uri().contains("Admin"));
            byte[] adminSecret = VoidAuthTotp.decodeSecret(enrollment.secret());
            String confirmCode = VoidAuthTotp.code(adminSecret, now.get().getEpochSecond());
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                    recovery.confirmAdminEnrollment(uuid, confirmCode.toCharArray(), address));
            assertTrue(recovery.hasAdminEnrollment(uuid));
            // No second enrollment while one is active.
            assertTrue(recovery.beginAdminEnrollment(uuid, "VoidAuth").isEmpty());

            // A fresh code logs in once; replaying it must fail (counter consumed).
            now.set(now.get().plusSeconds(30));
            char[] loginCode = VoidAuthTotp.code(adminSecret, now.get().getEpochSecond()).toCharArray();
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                    recovery.verifyAdminLogin(uuid, loginCode, address));
            assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE,
                    recovery.verifyAdminLogin(uuid, loginCode, address));

            // The recovery enrollment is independent: its code cannot log an admin
            // in, and the admin code cannot reset the password.
            var recoveryEnrollment = recovery.beginEnrollment(uuid, "VoidAuth").orElseThrow();
            byte[] recoverySecret = VoidAuthTotp.decodeSecret(recoveryEnrollment.secret());
            String recoveryCode = VoidAuthTotp.code(recoverySecret, now.get().getEpochSecond());
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                    recovery.confirmEnrollment(uuid, recoveryCode.toCharArray(), address));
            now.set(now.get().plusSeconds(30));
            char[] recoveryLoginCode =
                    VoidAuthTotp.code(recoverySecret, now.get().getEpochSecond()).toCharArray();
            assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE,
                    recovery.verifyAdminLogin(uuid, recoveryLoginCode, address));
            char[] adminRecoverCode =
                    VoidAuthTotp.code(adminSecret, now.get().getEpochSecond()).toCharArray();
            assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE,
                    recovery.recover(uuid, adminRecoverCode,
                            "other-secret".toCharArray(), "other-secret".toCharArray(), address));
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.login(uuid, "admin-secret".toCharArray()));
        }
    }
}
