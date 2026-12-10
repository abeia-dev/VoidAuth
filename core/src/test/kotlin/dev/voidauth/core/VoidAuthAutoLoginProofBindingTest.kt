package dev.voidauth.core

import java.nio.file.Path
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.UUID
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

/**
 * Regression tests for auto-login proof revocation: a [VoidAuthAutoLoginService.LoginProof]
 * captured before a password change must never be able to re-create the persistent grant
 * after the credential changed. The grant row itself is cleared by the hash update; these
 * tests pin the proof-binding side so a stale proof cannot re-mint it.
 */
class VoidAuthAutoLoginProofBindingTest {
    @TempDir lateinit var directory: Path

    private fun fixture(name: String): Triple<VoidAuthAccountStore, VoidAuthSessionStore, VoidAuthAutoLoginService> {
        val accounts = VoidAuthAccountStore.sqlite(directory.resolve(name), 1)
        val clock = Clock.fixed(Instant.parse("2026-12-08T00:00:00Z"), ZoneOffset.UTC)
        val sessions = VoidAuthSessionStore(clock, Duration.ofMinutes(5))
        val key = ByteArray(32)
        SecureRandom().nextBytes(key)
        return Triple(accounts, sessions, VoidAuthAutoLoginService(accounts, sessions, clock, key))
    }

    @Test
    fun `stale proof captured before password change cannot recreate the grant`() {
        val uuid = UUID.randomUUID()
        val (accounts, sessions, auto) = fixture("stale-proof.db")
        accounts.use {
            val auth = VoidAuthAuthService(accounts, VoidAuthPasswordStorage(8192, 1, 1),
                Clock.fixed(Instant.parse("2026-12-08T00:00:00Z"), ZoneOffset.UTC))
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "ProofUser",
                "first-secret".toCharArray(), "first-secret".toCharArray(),
                VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE))

            // login with the first password and capture the proof while the session is live
            sessions.begin(uuid, "192.0.2.20", VoidAuthSessionStore.Identity.JAVA_OFFLINE)
            assertTrue(sessions.authenticate(uuid, "192.0.2.20"))
            val staleProof = auto.capture(uuid, "192.0.2.20").orElseThrow()
            sessions.disconnect(uuid)
            assertTrue(auto.remember(staleProof))
            assertTrue(accounts.trust(uuid).isPresent())

            // the password changes: the stored grant is revoked with the hash update
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.changePassword(uuid,
                "first-secret".toCharArray(), "second-secret".toCharArray(), "second-secret".toCharArray()))
            assertTrue(accounts.trust(uuid).isEmpty())

            // replaying the pre-change proof must NOT mint a new grant bound to the new hash
            assertFalse(auto.remember(staleProof),
                "stale proof recreated the auto-login grant after the password change")
            assertTrue(accounts.trust(uuid).isEmpty())
            sessions.begin(uuid, "192.0.2.20", VoidAuthSessionStore.Identity.JAVA_OFFLINE)
            assertFalse(auto.eligible(uuid, "192.0.2.20"),
                "auto-login honored after password change through a stale proof")
        }
    }

    @Test
    fun `stale proof also rejected after admin password reset`() {
        val uuid = UUID.randomUUID()
        val (accounts, sessions, auto) = fixture("admin-reset.db")
        accounts.use {
            val auth = VoidAuthAuthService(accounts, VoidAuthPasswordStorage(8192, 1, 1),
                Clock.fixed(Instant.parse("2026-12-08T00:00:00Z"), ZoneOffset.UTC))
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "AdminUser",
                "first-secret".toCharArray(), "first-secret".toCharArray(),
                VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE))
            sessions.begin(uuid, "192.0.2.21", VoidAuthSessionStore.Identity.JAVA_OFFLINE)
            assertTrue(sessions.authenticate(uuid, "192.0.2.21"))
            val staleProof = auto.capture(uuid, "192.0.2.21").orElseThrow()
            sessions.disconnect(uuid)
            assertTrue(auto.remember(staleProof))

            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                auth.adminSetPassword(uuid, "rotated-secret".toCharArray()))
            assertTrue(accounts.trust(uuid).isEmpty())
            assertFalse(auto.remember(staleProof))
            assertTrue(accounts.trust(uuid).isEmpty())
        }
    }

    @Test
    fun `fresh proof after login with the new password still grants auto-login`() {
        val uuid = UUID.randomUUID()
        val (accounts, sessions, auto) = fixture("fresh-proof.db")
        accounts.use {
            val clock = Clock.fixed(Instant.parse("2026-12-08T00:00:00Z"), ZoneOffset.UTC)
            val auth = VoidAuthAuthService(accounts, VoidAuthPasswordStorage(8192, 1, 1), clock)
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "FreshUser",
                "first-secret".toCharArray(), "first-secret".toCharArray(),
                VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE))
            sessions.begin(uuid, "192.0.2.22", VoidAuthSessionStore.Identity.JAVA_OFFLINE)
            assertTrue(sessions.authenticate(uuid, "192.0.2.22"))
            val staleProof = auto.capture(uuid, "192.0.2.22").orElseThrow()
            sessions.disconnect(uuid)
            assertTrue(auto.remember(staleProof))

            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.changePassword(uuid,
                "first-secret".toCharArray(), "second-secret".toCharArray(), "second-secret".toCharArray()))
            assertFalse(auto.remember(staleProof))

            // a valid re-login with the new password mints a fresh, working grant
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.login(uuid, "second-secret".toCharArray()))
            sessions.begin(uuid, "192.0.2.22", VoidAuthSessionStore.Identity.JAVA_OFFLINE)
            assertTrue(sessions.authenticate(uuid, "192.0.2.22"))
            val freshProof = auto.capture(uuid, "192.0.2.22").orElseThrow()
            sessions.disconnect(uuid)
            assertTrue(auto.remember(freshProof))
            assertTrue(accounts.trust(uuid).isPresent())
            sessions.begin(uuid, "192.0.2.22", VoidAuthSessionStore.Identity.JAVA_OFFLINE)
            assertTrue(auto.eligible(uuid, "192.0.2.22"))
            assertFalse(auto.eligible(uuid, "192.0.2.23"))
        }
    }
}
