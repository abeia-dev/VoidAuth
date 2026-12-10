package dev.voidauth.core

import com.google.zxing.BinaryBitmap
import com.google.zxing.client.j2se.BufferedImageLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.awt.image.BufferedImage
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.UUID
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class VoidAuthTotpUriTest {
    @TempDir
    lateinit var directory: Path

    private val secret = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private val accountId = UUID.fromString("12345678-1234-1234-1234-123456789abc")

    @Test
    fun `real QR round trips a UTF-8 issuer and reserved characters`() {
        val issuer = "Meu Servidor 雪 &/=?+#%'!"
        val uri = VoidAuthTotpUri.create(issuer, "Player_Name", accountId, secret)
        val parsed = URI.create(uri)
        val rawParts = parsed.rawPath.removePrefix("/").split(':')
        val parameters = parsed.rawQuery.split('&').associate {
            val (key, value) = it.split('=', limit = 2)
            key to decode(value)
        }
        assertEquals(2, rawParts.size)
        assertEquals(issuer, decode(rawParts[0]))
        assertEquals("Player_Name", decode(rawParts[1]))
        assertEquals(issuer, parameters["issuer"])
        assertEquals(secret, parameters["secret"])
        assertEquals("SHA1", parameters["algorithm"])
        assertEquals("6", parameters["digits"])
        assertEquals("30", parameters["period"])
        assertTrue(parsed.rawPath.contains("%20"))
        assertFalse(parsed.rawQuery.contains("issuer=Meu+"))
        assertEquals(uri, decodeMapQr(uri))
    }

    @Test
    fun `colon is replaced deterministically because the Key URI spec forbids it in labels`() {
        val report = VoidAuthTotpUri.createReport("bad:name & co", "we:ird", accountId, secret)
        assertEquals(VoidAuthTotpUri.Source.SANITIZED, report.issuerSource)
        assertEquals(VoidAuthTotpUri.Source.SANITIZED, report.accountSource)
        assertEquals(2, report.warnings.size)
        assertEquals("bad-name & co", report.issuer)
        assertEquals("we-ird", report.account)
        assertFalse(report.warnings[0].contains(secret))
        assertEquals(report.uri, VoidAuthTotpUri.create("bad:name & co", "we:ird", accountId, secret))
        // The label must never carry an encoded colon that a decoder could read back
        // as the separator.
        assertFalse(report.uri.contains("%3A"))
        assertFalse(report.uri.contains("%3a"))
        assertEquals(report.uri, decodeMapQr(report.uri))
    }

    @Test
    fun `spec strict parser finds exactly one separator after decoding the label`() {
        for ((issuerName, accountName) in listOf(
            "bad:name & co" to "we:ird",
            "a:b:c" to "x:y",
            "Servidor" to "Jogador",
            "雪:サーバー" to "プレイヤー:雪"
        )) {
            val report = VoidAuthTotpUri.createReport(issuerName, accountName, accountId, secret)
            val parsed = URI.create(report.uri)
            // Strict reading per the wiki: decode the label first, then the label must
            // contain exactly one ':' acting as the issuer/account separator.
            val decodedLabel = decode(parsed.rawPath.removePrefix("/"))
            val parts = decodedLabel.split(':')
            assertEquals(2, parts.size, "label '$decodedLabel' must have exactly one separator")
            assertEquals(report.issuer, parts[0])
            assertEquals(report.account, parts[1])
            assertFalse(report.issuer.contains(':'))
            assertFalse(report.account.contains(':'))
            val parameters = parsed.rawQuery.split('&').associate {
                val (key, value) = it.split('=', limit = 2)
                key to decode(value)
            }
            // Label issuer and issuer parameter are the same value.
            assertEquals(report.issuer, parameters["issuer"])
            assertEquals(report.uri, decodeMapQr(report.uri))
        }
    }

    @Test
    fun `oversized names are truncated at code point boundaries with an ellipsis in both parts`() {
        for (name in listOf("🚀".repeat(80), "a".repeat(10_000), "Servidor ".repeat(40), "雪".repeat(200))) {
            val report = VoidAuthTotpUri.createReport(name, "Player", accountId, secret)
            assertEquals(VoidAuthTotpUri.Source.TRUNCATED, report.issuerSource)
            assertEquals(1, report.warnings.size)
            assertFalse(report.warnings[0].contains(secret))
            assertTrue(report.issuer.endsWith("…"))
            assertTrue(report.issuer.codePointCount(0, report.issuer.length) <
                name.codePointCount(0, name.length))
            val parsed = URI.create(report.uri)
            val rawIssuer = parsed.rawPath.removePrefix("/").split(':')[0]
            assertTrue(rawIssuer.length <= VoidAuthTotpUri.MAX_ENCODED_ISSUER)
            assertTrue(rawIssuer.endsWith("%E2%80%A6"))
            val parameters = parsed.rawQuery.split('&').associate {
                val (key, value) = it.split('=', limit = 2)
                key to decode(value)
            }
            // Both parts of the URI carry the same recognizable truncated name.
            assertEquals(decode(rawIssuer), parameters["issuer"])
            assertEquals(report.issuer, parameters["issuer"])
            assertTrue(report.uri.length <= 512)
            assertEquals(report.uri, decodeMapQr(report.uri))
        }
        // Exactly at the encoded limit the name is kept whole; one char over it is cut.
        val exact = VoidAuthTotpUri.createReport("a".repeat(VoidAuthTotpUri.MAX_ENCODED_ISSUER),
            "Player", accountId, secret)
        assertEquals(VoidAuthTotpUri.Source.CONFIGURED, exact.issuerSource)
        assertTrue(exact.warnings.isEmpty())
        assertEquals("a".repeat(VoidAuthTotpUri.MAX_ENCODED_ISSUER), exact.issuer)
        assertEquals(VoidAuthTotpUri.Source.TRUNCATED, VoidAuthTotpUri.createReport(
            "a".repeat(VoidAuthTotpUri.MAX_ENCODED_ISSUER + 1), "Player", accountId, secret).issuerSource)
        // Largest possible URI still fits the 128x128 map and decodes.
        val largest = VoidAuthTotpUri.create("a".repeat(120), "b".repeat(64), accountId, secret)
        assertTrue(largest.length <= 512)
        assertEquals(largest, decodeMapQr(largest))
    }

    @Test
    fun `unrepresentable names fall back to the default only with an explicit warning`() {
        for (name in listOf(null, "", "   ", "bad\nname", "\uD800", "zero\u200Bwidth", "bom\uFEFFhere")) {
            val report = VoidAuthTotpUri.createReport(name, "Player", accountId, secret)
            assertEquals(VoidAuthTotpUri.Source.DEFAULT, report.issuerSource)
            assertEquals(VoidAuthTotpUri.DEFAULT_ISSUER, report.issuer)
            assertEquals(report.uri, VoidAuthTotpUri.create(name, "Player", accountId, secret))
            assertTrue(report.uri.startsWith("otpauth://totp/VoidAuth:Player?"))
            assertTrue(report.uri.contains("&issuer=VoidAuth&"))
            assertEquals(report.uri, decodeMapQr(report.uri))
            if (name == null) {
                assertTrue(report.warnings.isEmpty())
            } else {
                assertEquals(1, report.warnings.size)
                assertFalse(report.warnings[0].contains(secret))
                assertTrue(report.warnings[0].contains("VoidAuth"))
            }
        }
        // A blank account name falls back to the account UUID, also with a warning.
        val report = VoidAuthTotpUri.createReport("Server", "  ", accountId, secret)
        assertEquals(VoidAuthTotpUri.Source.DEFAULT, report.accountSource)
        assertEquals(accountId.toString(), report.account)
        assertTrue(report.uri.contains(":$accountId?"))
        assertEquals(1, report.warnings.size)
        assertEquals(report.uri, decodeMapQr(report.uri))
    }

    @Test
    fun `unicode issuer and account survive real QR decoding`() {
        val issuer = "雪のサーバー 🚀 Café ñ Michał"
        val report = VoidAuthTotpUri.createReport(issuer, "Jogador_雪", accountId, secret)
        assertEquals(VoidAuthTotpUri.Source.CONFIGURED, report.issuerSource)
        assertTrue(report.warnings.isEmpty())
        assertEquals(report.uri, decodeMapQr(report.uri))
        val parsed = URI.create(report.uri)
        val rawParts = parsed.rawPath.removePrefix("/").split(':')
        assertEquals(issuer, decode(rawParts[0]))
        assertEquals("Jogador_雪", decode(rawParts[1]))
        val parameters = parsed.rawQuery.split('&').associate {
            val (key, value) = it.split('=', limit = 2)
            key to decode(value)
        }
        assertEquals(issuer, parameters["issuer"])
    }

    @Test
    fun `secret must still be a valid base32 value`() {
        assertThrows(IllegalArgumentException::class.java) {
            VoidAuthTotpUri.create("Server", "Player", accountId, "too-short")
        }
        assertThrows(IllegalArgumentException::class.java) {
            VoidAuthTotpUri.create("Server", "Player", accountId, "ABCDEFGHIJKLMNOPQRSTUVWXYZ23456!")
        }
    }

    @Test
    fun `loading a changed server name only affects new enrollments`() {
        val clock = Clock.fixed(Instant.parse("2026-12-01T00:00:00Z"), ZoneOffset.UTC)
        val uuid = UUID.randomUUID()
        val address = "192.0.2.21"
        Files.writeString(directory.resolve("config.yml"), "language: en\nserver-name: 'Old Server'\n")
        val oldName = VoidAuthI18n.load(directory).serverName()
        VoidAuthAccountStore.sqlite(directory.resolve("accounts.db"), 1).use { accounts ->
            val sessions = VoidAuthSessionStore(clock, Duration.ofMinutes(5))
            val passwords = VoidAuthPasswordStorage(8192, 1, 1)
            val auth = VoidAuthAuthService(accounts, passwords, clock)
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.register(uuid, "QrUser",
                "initial-password".toCharArray(), "initial-password".toCharArray()))
            val key = ByteArray(32)
            SecureRandom().nextBytes(key)
            val recovery = VoidAuthRecoveryService(accounts, sessions, passwords,
                VoidAuthPasswordPolicy.defaults(), VoidAuthRecoveryCrypto(key, SecureRandom()),
                clock, SecureRandom())
            assertTrue(recovery.beginEnrollment(uuid, oldName).isEmpty)
            sessions.begin(uuid, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE)
            assertTrue(sessions.authenticate(uuid, address))
            val oldEnrollment = recovery.beginEnrollment(uuid, oldName).orElseThrow()
            assertTrue(oldEnrollment.uri().contains("issuer=Old%20Server"))
            assertTrue(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid))
            recovery.reconfigure(VoidAuthPasswordPolicy.defaults(), VoidAuthRecoveryCrypto(key, SecureRandom()))
            assertTrue(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid))
            val oldSecret = VoidAuthTotp.decodeSecret(oldEnrollment.secret())
            val code = VoidAuthTotp.code(oldSecret, clock.instant().epochSecond)
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS,
                recovery.confirmEnrollment(uuid, code.toCharArray(), address))
            assertFalse(VoidAuthPendingCodeGuard.shouldBlockChat(recovery, uuid))
            val stored = accounts.recovery(uuid).orElseThrow().secretCipher()

            Files.writeString(directory.resolve("config.yml"), "language: en\nserver-name: 'New & Server'\n")
            val newName = VoidAuthI18n.load(directory).serverName()
            val newEnrollment = recovery.beginEnrollment(uuid, newName).orElseThrow()
            assertTrue(newEnrollment.uri().contains("issuer=New%20%26%20Server"))
            assertEquals(newEnrollment.uri(), decodeMapQr(newEnrollment.uri()))
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS, recovery.cancelEnrollment(uuid))
            assertArrayEquals(stored, accounts.recovery(uuid).orElseThrow().secretCipher())
            sessions.disconnect(uuid)
            sessions.begin(uuid, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE)
            val laterCode = VoidAuthTotp.code(oldSecret, clock.instant().epochSecond + 30)
            val later = Clock.offset(clock, Duration.ofSeconds(30))
            val laterService = VoidAuthRecoveryService(accounts, sessions, passwords,
                VoidAuthPasswordPolicy.defaults(), VoidAuthRecoveryCrypto(key, SecureRandom()),
                later, SecureRandom())
            assertEquals(VoidAuthRecoveryService.Result.SUCCESS, laterService.recover(uuid,
                laterCode.toCharArray(), "replacement-password".toCharArray(),
                "replacement-password".toCharArray(), address))
            assertFalse(sessions.isAuthenticated(uuid))
            assertFalse(newEnrollment.toString().contains(newEnrollment.secret()))
        }
    }

    private fun decode(value: String): String = URLDecoder.decode(value, StandardCharsets.UTF_8)

    /** Render using the same 128x128 layout as the in-game maps before decoding. */
    private fun decodeMapQr(uri: String): String {
        val modules = VoidAuthQrCode.create(uri)
        assertTrue(modules.size + 8 <= 128)
        val scale = maxOf(1, 128 / (modules.size + 8))
        val offset = (128 - modules.size * scale) / 2
        // Minecraft magnifies map pixels on screen; enlarge with nearest-neighbour pixels, not
        // interpolation, so the decoder still sees exactly the same 128x128 map.
        val zoom = 4
        val image = BufferedImage(128 * zoom, 128 * zoom, BufferedImage.TYPE_INT_RGB)
        for (y in 0 until 128 * zoom) for (x in 0 until 128 * zoom) image.setRGB(x, y, 0xffffff)
        for (y in modules.indices) for (x in modules[y].indices) {
            if (modules[y][x]) for (dy in 0 until scale * zoom) for (dx in 0 until scale * zoom) {
                image.setRGB((offset + x * scale) * zoom + dx, (offset + y * scale) * zoom + dy, 0)
            }
        }
        return QRCodeReader().decode(BinaryBitmap(HybridBinarizer(BufferedImageLuminanceSource(image)))).text
    }
}
