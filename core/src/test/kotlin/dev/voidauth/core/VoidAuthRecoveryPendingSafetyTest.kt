package dev.voidauth.core

import java.nio.file.Path
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.UUID
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

/** Exercises recovery through the same pending session used by the chat command. */
class VoidAuthRecoveryPendingSafetyTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `pending recovery requires correct code and confirmation and never logs in`() {
        fixture().use { f ->
            val currentCode = f.nextCode()
            assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE,
                f.recover(UUID.randomUUID(), currentCode, "replacement-pass", "replacement-pass"))
            f.sessions.begin(f.otherId, f.address, VoidAuthSessionStore.Identity.JAVA_OFFLINE)
            assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE,
                f.recover(f.otherId, currentCode, "replacement-pass", "replacement-pass"))
            assertEquals(VoidAuthRecoveryService.Result.INVALID_PASSWORD,
                f.recover(f.ownerId, currentCode, "replacement-pass", "different-pass"))
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                f.recover(f.ownerId, currentCode, "replacement-pass", "replacement-pass"))
            assertFalse(f.sessions.isAuthenticated(f.ownerId))
            assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE,
                f.recover(f.ownerId, currentCode, "another-password", "another-password"))
            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD,
                f.auth.login(f.ownerId, "first-password".toCharArray()))
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                f.auth.login(f.ownerId, "replacement-pass".toCharArray()))
            assertFalse(f.sessions.isAuthenticated(f.ownerId))
        }
    }

    @Test
    fun `five incorrect codes impose a cooldown on account and address`() {
        fixture().use { f ->
            val otherSecret = f.enrollOther()
            val correct = f.nextCode()
            val otherCode = VoidAuthTotp.code(otherSecret, f.now.epochSecond)
            val accepted = listOf(-30L, 0L, 30L).map {
                VoidAuthTotp.code(f.secret, f.now.epochSecond + it)
            }.toSet()
            val invalid = listOf("000000", "000001", "000002", "000003").first { it !in accepted }
            repeat(5) {
                assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE,
                    f.recover(f.ownerId, invalid, "replacement-pass", "replacement-pass"))
            }
            f.reload()
            assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE,
                f.recover(f.ownerId, correct, "replacement-pass", "replacement-pass"))
            assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE,
                f.recover(f.ownerId, correct, "replacement-pass", "replacement-pass", "192.0.2.52"))
            assertEquals(VoidAuthRecoveryService.Result.INVALID_CODE,
                f.recover(f.otherId, otherCode, "other-replacement", "other-replacement"))
            assertFalse(f.sessions.isAuthenticated(f.ownerId))
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                f.auth.login(f.ownerId, "first-password".toCharArray()))

            f.now = f.now.plusSeconds(61)
            val freshCode = VoidAuthTotp.code(f.secret, f.now.epochSecond)
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                f.recover(f.ownerId, freshCode, "replacement-pass", "replacement-pass"))
            val freshOtherCode = VoidAuthTotp.code(otherSecret, f.now.epochSecond)
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                f.recover(f.otherId, freshOtherCode, "other-replacement", "other-replacement"))
            assertFalse(f.sessions.isAuthenticated(f.ownerId))
            assertFalse(f.sessions.isAuthenticated(f.otherId))
        }
    }

    @Test
    fun `enrollment surfaces safe label warnings and never leaks the secret`() {
        Fixture(directory).use { f ->
            assertEquals(VoidAuthAuthService.Result.SUCCESS, f.auth.register(f.ownerId, "LabelUser",
                "first-password".toCharArray(), "first-password".toCharArray(),
                VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE))
            f.sessions.begin(f.ownerId, f.address, VoidAuthSessionStore.Identity.JAVA_OFFLINE)
            assertTrue(f.sessions.authenticate(f.ownerId, f.address))

            val clean = f.recovery.beginEnrollment(f.ownerId, "Servidor & Café").orElseThrow()
            assertTrue(clean.uriWarnings().isEmpty())
            assertTrue(clean.uri().contains("issuer=Servidor%20%26%20Caf%C3%A9"))
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS, f.recovery.cancelEnrollment(f.ownerId))

            val colon = f.recovery.beginEnrollment(f.ownerId, "Nome:legal").orElseThrow()
            assertEquals(1, colon.uriWarnings().size)
            assertTrue(colon.uri().contains("Nome-legal"))
            assertFalse(colon.uri().contains("%3A"))
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS, f.recovery.cancelEnrollment(f.ownerId))

            val huge = f.recovery.beginEnrollment(f.ownerId, "🚀".repeat(80)).orElseThrow()
            assertEquals(1, huge.uriWarnings().size)
            assertTrue(huge.uri().contains("%E2%80%A6"))
            assertFalse(huge.uriWarnings()[0].contains(huge.secret()))
            assertFalse(huge.toString().contains(huge.secret()))
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS, f.recovery.cancelEnrollment(f.ownerId))

            val unsafe = f.recovery.beginEnrollment(f.ownerId, "bad\nname").orElseThrow()
            assertEquals(1, unsafe.uriWarnings().size)
            assertTrue(unsafe.uri().contains("&issuer=VoidAuth&"))
            assertFalse(unsafe.uriWarnings()[0].contains(unsafe.secret()))
        }
    }

    private fun fixture(): Fixture {
        val f = Fixture(directory)
        assertEquals(VoidAuthAuthService.Result.SUCCESS, f.auth.register(f.ownerId, "RecoverChat",
            "first-password".toCharArray(), "first-password".toCharArray(),
            VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE))
        f.sessions.begin(f.ownerId, f.address, VoidAuthSessionStore.Identity.JAVA_OFFLINE)
        assertTrue(f.sessions.authenticate(f.ownerId, f.address))
        val enrollment = f.recovery.beginEnrollment(f.ownerId, "Servidor").orElseThrow()
        f.secret = VoidAuthTotp.decodeSecret(enrollment.secret())
        val code = VoidAuthTotp.code(f.secret, f.now.epochSecond)
        assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
            f.recovery.confirmEnrollment(f.ownerId, code.toCharArray(), f.address))
        f.sessions.disconnect(f.ownerId)
        f.sessions.begin(f.ownerId, f.address, VoidAuthSessionStore.Identity.JAVA_OFFLINE)
        return f
    }

    private class Fixture(directory: Path) : AutoCloseable {
        var now: Instant = Instant.parse("2026-12-01T00:00:00Z")
        val clock: Clock = object : Clock() {
            override fun getZone(): ZoneId = ZoneOffset.UTC
            override fun withZone(zone: ZoneId): Clock = this
            override fun instant(): Instant = now
        }
        val ownerId: UUID = UUID.randomUUID()
        val otherId: UUID = UUID.randomUUID()
        val address = "192.0.2.51"
        val accounts: VoidAuthAccountStore = VoidAuthAccountStore.sqlite(directory.resolve("accounts.db"), 1)
        val sessions = VoidAuthSessionStore(clock, Duration.ofMinutes(5))
        private val passwords = VoidAuthPasswordStorage(8192, 1, 1)
        val auth = VoidAuthAuthService(accounts, passwords, clock)
        private val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val recovery = VoidAuthRecoveryService(accounts, sessions, passwords,
            VoidAuthPasswordPolicy.defaults(), VoidAuthRecoveryCrypto(key, SecureRandom()),
            clock, SecureRandom())
        lateinit var secret: ByteArray

        fun nextCode(): String {
            now = now.plusSeconds(30)
            return VoidAuthTotp.code(secret, now.epochSecond)
        }

        fun reload() {
            recovery.reconfigure(VoidAuthPasswordPolicy.defaults(), VoidAuthRecoveryCrypto(key, SecureRandom()))
        }

        fun enrollOther(): ByteArray {
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(otherId, "OtherChat",
                "other-first-pass".toCharArray(), "other-first-pass".toCharArray(),
                VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE))
            sessions.begin(otherId, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE)
            assertTrue(sessions.authenticate(otherId, address))
            val enrollment = recovery.beginEnrollment(otherId, "Servidor").orElseThrow()
            val otherSecret = VoidAuthTotp.decodeSecret(enrollment.secret())
            val code = VoidAuthTotp.code(otherSecret, now.epochSecond)
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                recovery.confirmEnrollment(otherId, code.toCharArray(), address))
            sessions.disconnect(otherId)
            sessions.begin(otherId, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE)
            return otherSecret
        }

        fun recover(uuid: UUID, code: String, password: String, confirmation: String,
            remoteAddress: String = address): VoidAuthRecoveryService.Result =
            recovery.recover(uuid, code.toCharArray(), password.toCharArray(), confirmation.toCharArray(), remoteAddress)

        override fun close() {
            accounts.close()
        }
    }
}
