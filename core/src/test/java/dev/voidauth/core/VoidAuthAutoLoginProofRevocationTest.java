package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Regression tests for auto-login proof revocation: a {@code LoginProof} captured before a password
 * change must never mint a fresh trusted-login grant after the credential changed. The grant itself
 * is already revoked by {@code updateHash} (clearTrust) and by the credential-tag check in
 * {@code eligible}; these tests pin the write side ({@code remember}).
 */
final class VoidAuthAutoLoginProofRevocationTest {
    @TempDir Path directory;

    private static final String ADDRESS = "192.0.2.1";

    private record Fixture(VoidAuthAccountStore accounts, VoidAuthSessionStore sessions,
            VoidAuthAuthService auth, VoidAuthAutoLoginService auto, UUID uuid) implements AutoCloseable {
        @Override public void close() throws Exception { accounts.close(); }
    }

    private Fixture fixture(String name) throws Exception {
        UUID uuid = UUID.randomUUID();
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        Clock clock = Clock.fixed(Instant.parse("2026-12-08T00:00:00Z"), ZoneOffset.UTC);
        var accounts = VoidAuthAccountStore.sqlite(directory.resolve(name), 1);
        var sessions = new VoidAuthSessionStore(clock, Duration.ofMinutes(5));
        var auth = new VoidAuthAuthService(accounts, new VoidAuthPasswordStorage(8192, 1, 1), clock);
        var auto = new VoidAuthAutoLoginService(accounts, sessions, clock, key);
        assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "ProofPlayer",
                "first-secret".toCharArray(), "first-secret".toCharArray()));
        return new Fixture(accounts, sessions, auth, auto, uuid);
    }

    private static void beginOffline(VoidAuthSessionStore sessions, UUID uuid) {
        sessions.begin(uuid, ADDRESS, VoidAuthSessionStore.Identity.JAVA_OFFLINE);
    }

    @Test void staleProofCannotRecreateTrustAfterPlayerPasswordChange() throws Exception {
        try (var f = fixture("stale-player.db")) {
            beginOffline(f.sessions(), f.uuid());
            assertTrue(f.sessions().authenticate(f.uuid(), ADDRESS));
            var staleProof = f.auto().capture(f.uuid(), ADDRESS).orElseThrow();
            assertTrue(f.auto().remember(staleProof));
            assertTrue(f.accounts().trust(f.uuid()).isPresent());

            // the player changes the password: the stored grant is revoked
            assertEquals(VoidAuthAuthService.Result.SUCCESS, f.auth().changePassword(f.uuid(),
                    "first-secret".toCharArray(), "second-secret".toCharArray(), "second-secret".toCharArray()));
            assertTrue(f.accounts().trust(f.uuid()).isEmpty());
            beginOffline(f.sessions(), f.uuid());
            assertFalse(f.auto().eligible(f.uuid(), ADDRESS));

            // the pre-change proof must NOT mint a fresh grant bound to the new credential
            assertFalse(f.auto().remember(staleProof));
            assertTrue(f.accounts().trust(f.uuid()).isEmpty());
            beginOffline(f.sessions(), f.uuid());
            assertFalse(f.auto().eligible(f.uuid(), ADDRESS));
        }
    }

    @Test void staleProofCannotRecreateTrustAfterAdminPasswordReset() throws Exception {
        try (var f = fixture("stale-admin.db")) {
            beginOffline(f.sessions(), f.uuid());
            assertTrue(f.sessions().authenticate(f.uuid(), ADDRESS));
            var staleProof = f.auto().capture(f.uuid(), ADDRESS).orElseThrow();
            assertTrue(f.auto().remember(staleProof));

            // administrative reset (does not know the current password) also revokes the grant
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    f.auth().adminSetPassword(f.uuid(), "admin-secret".toCharArray()));
            assertTrue(f.accounts().trust(f.uuid()).isEmpty());

            assertFalse(f.auto().remember(staleProof));
            assertTrue(f.accounts().trust(f.uuid()).isEmpty());
            beginOffline(f.sessions(), f.uuid());
            assertFalse(f.auto().eligible(f.uuid(), ADDRESS));
        }
    }

    @Test void staleProofCannotRecreateTrustAfterTotpRecovery() throws Exception {
        try (var f = fixture("stale-recovery.db")) {
            beginOffline(f.sessions(), f.uuid());
            assertTrue(f.sessions().authenticate(f.uuid(), ADDRESS));
            var staleProof = f.auto().capture(f.uuid(), ADDRESS).orElseThrow();
            assertTrue(f.auto().remember(staleProof));

            byte[] key = new byte[32];
            new SecureRandom().nextBytes(key);
            var recovery = new VoidAuthRecoveryService(f.accounts(), f.sessions(),
                    new VoidAuthPasswordStorage(8192, 1, 1), VoidAuthPasswordPolicy.defaults(),
                    new VoidAuthRecoveryCrypto(key, new SecureRandom()),
                    Clock.fixed(Instant.parse("2026-12-08T00:00:00Z"), ZoneOffset.UTC), new SecureRandom());
            var enrollment = recovery.beginEnrollment(f.uuid()).orElseThrow();
            byte[] secret = VoidAuthTotp.decodeSecret(enrollment.secret());
            String code = VoidAuthTotp.code(secret, Instant.parse("2026-12-08T00:00:00Z").getEpochSecond());
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                    recovery.confirmEnrollment(f.uuid(), code.toCharArray(), ADDRESS));
            String code2 = VoidAuthTotp.code(secret, Instant.parse("2026-12-08T00:00:30Z").getEpochSecond());
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS, recovery.recover(f.uuid(),
                    code2.toCharArray(), "recovered-secret".toCharArray(), "recovered-secret".toCharArray(), ADDRESS));
            assertTrue(f.accounts().trust(f.uuid()).isEmpty());

            assertFalse(f.auto().remember(staleProof));
            assertTrue(f.accounts().trust(f.uuid()).isEmpty());
            beginOffline(f.sessions(), f.uuid());
            assertFalse(f.auto().eligible(f.uuid(), ADDRESS));
        }
    }

    @Test void freshProofAfterReloginWithNewPasswordStillGrantsAutoLogin() throws Exception {
        // control: valid sessions are not broken — after re-login with the new password a fresh
        // proof still mints a grant and eligible() honors it from the same IP
        try (var f = fixture("fresh.db")) {
            beginOffline(f.sessions(), f.uuid());
            assertTrue(f.sessions().authenticate(f.uuid(), ADDRESS));
            assertTrue(f.auto().remember(f.auto().capture(f.uuid(), ADDRESS).orElseThrow()));

            assertEquals(VoidAuthAuthService.Result.SUCCESS, f.auth().changePassword(f.uuid(),
                    "first-secret".toCharArray(), "second-secret".toCharArray(), "second-secret".toCharArray()));
            assertTrue(f.accounts().trust(f.uuid()).isEmpty());

            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    f.auth().login(f.uuid(), "second-secret".toCharArray()));
            beginOffline(f.sessions(), f.uuid());
            assertTrue(f.sessions().authenticate(f.uuid(), ADDRESS));
            var freshProof = f.auto().capture(f.uuid(), ADDRESS).orElseThrow();
            assertTrue(f.auto().remember(freshProof));
            assertTrue(f.accounts().trust(f.uuid()).isPresent());
            beginOffline(f.sessions(), f.uuid());
            assertTrue(f.auto().eligible(f.uuid(), ADDRESS));
            assertFalse(f.auto().eligible(f.uuid(), "192.0.2.2"));
        }
    }
}
