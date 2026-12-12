package dev.voidauth.core

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Clock
import java.time.Duration
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

/**
 * Tests of the `/voidauth update` command actions.
 *
 * The whole chain runs against a local stub of the GitHub releases API, so the test proves the
 * behaviour an administrator sees: the status always names the next command, `confirm` performs
 * the whole chain at once, and an invalid option is refused with the list of the valid ones.
 */
class VoidAuthUpdateActionsTest {

    private companion object {
        const val JAR_BYTES = "fake jar content for the update test"
        const val CURRENT_VERSION = "0.1.2"
        const val NEW_VERSION = "0.1.3"
    }

    @TempDir
    lateinit var directory: Path

    private lateinit var server: HttpServer
    private lateinit var checker: VoidAuthUpdateChecker
    private lateinit var actions: VoidAuthUpdateActions
    private lateinit var currentJar: Path
    private lateinit var targetFolder: Path
    private var releaseVersion: String? = NEW_VERSION

    @BeforeEach
    fun startStub() {
        val jar = JAR_BYTES.toByteArray(StandardCharsets.UTF_8)
        val digest = MessageDigest.getInstance("SHA-256").digest(jar)
            .joinToString("") { "%02x".format(it) }
        server = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
        server.createContext("/releases/latest") { exchange ->
            val version = releaseVersion
            val body = if (version == null) {
                """{"tag_name":"v$CURRENT_VERSION"}"""
            } else {
                """{"tag_name":"v$version","html_url":"http://localhost/releases/v$version",
                   "assets":[{"name":"VoidAuth-$version.jar",
                   "browser_download_url":"http://localhost:${server.address.port}/asset/VoidAuth-$version.jar",
                   "size":${jar.size},"digest":"sha256:$digest"}]}"""
            }
            respond(exchange, 200, body)
        }
        server.createContext("/asset/") { exchange ->
            respond(exchange, 200, JAR_BYTES)
        }
        server.start()

        val base = "http://localhost:${server.address.port}"
        checker = VoidAuthUpdateChecker(
            "$base/releases/latest",
            Duration.ofSeconds(2),
            Duration.ofSeconds(5),
            Duration.ofMinutes(1),
            System.getLogger("VoidAuthTest"),
            Clock.systemUTC(),
            { true },
            VoidAuthMessageResolver.englishOnly())

        val plugins = directory.resolve("plugins")
        currentJar = plugins.resolve("VoidAuth-0.1.2.jar")
        Files.createDirectories(plugins)
        Files.writeString(currentJar, "running jar")
        targetFolder = plugins

        Files.writeString(directory.resolve("config.yml"), """
            atualizacao:
              habilitado: true
              modo: AVISAR
              intervalo-minutos: 360
        """.trimIndent())

        val config = VoidAuthUpdateConfig.Holder()
        config.reload(directory.resolve("config.yml"))
        actions = VoidAuthUpdateActions(
            checker,
            VoidAuthUpdateTarget(
                VoidAuthUpdateChecker.Module.BUKKIT,
                directory,
                targetFolder,
                currentJar,
                CURRENT_VERSION),
            config,
            VoidAuthMessageResolver.englishOnly(),
            Clock.systemUTC())
    }

    @AfterEach
    fun stopStub() {
        if (::server.isInitialized) server.stop(0)
    }

    @Test
    fun `status names the mode and the next command when an update exists`() {
        val result = actions.status()
        val text = result.lines().joinToString("\n")
        assertTrue(result.success(), "status must succeed: $text")
        assertTrue(text.contains("Latest version is $NEW_VERSION"), text)
        assertTrue(text.contains("/voidauth update confirm"), text)
        assertTrue(text.contains("AVISAR"), text)
    }

    @Test
    fun `status says there is nothing to do when the version is current`() {
        releaseVersion = null
        val result = actions.status()
        val text = result.lines().joinToString("\n")
        assertTrue(result.success(), text)
        assertTrue(text.contains("Nothing to do"), text)
        assertFalse(text.contains("/voidauth update confirm"), text)
    }

    @Test
    fun `confirm downloads, authorizes and stages the new version in one step`() {
        val result = actions.confirm()
        val text = result.lines().joinToString("\n")
        assertTrue(result.success(), text)
        assertTrue(text.contains("Downloading $NEW_VERSION"), text)
        assertTrue(text.contains("Owner authorization recorded"), text)
        assertTrue(text.contains("ready"), text)
        // The authorization was recorded for the owner.
        assertTrue(Files.isRegularFile(directory.resolve(VoidAuthUpdateAuthorization.FILE_NAME)))
        // The update was staged next to the running jar, and the running jar was not touched.
        val staged = VoidAuthUpdateApplier.stageTarget(currentJar)
        assertTrue(Files.isRegularFile(staged), "staged file missing: $staged")
        assertEquals("running jar", Files.readString(currentJar))
        // The downloaded sidecar was moved into the update folder.
        assertFalse(Files.exists(targetFolder.resolve("VoidAuth-$NEW_VERSION.jar")))
    }

    @Test
    fun `confirm without an available update changes nothing`() {
        releaseVersion = null
        val result = actions.confirm()
        val text = result.lines().joinToString("\n")
        assertFalse(result.success(), text)
        assertTrue(text.contains("Nothing to do"), text)
        assertFalse(Files.exists(directory.resolve(VoidAuthUpdateAuthorization.FILE_NAME)))
    }

    @Test
    fun `confirm refuses an existing jar with the wrong digest`() {
        val jar = targetFolder.resolve("VoidAuth-$NEW_VERSION.jar")
        Files.writeString(jar, "x".repeat(JAR_BYTES.length))
        val result = actions.confirm()
        assertFalse(result.success(), result.lines().joinToString("\n"))
        assertFalse(Files.exists(VoidAuthUpdateApplier.stageTarget(currentJar)))
        assertFalse(Files.exists(directory.resolve(VoidAuthUpdateAuthorization.FILE_NAME)))
        assertEquals("x".repeat(JAR_BYTES.length), Files.readString(jar))
    }

    @Test
    fun `apply refuses an altered downloaded jar`() {
        assertTrue(actions.download().success())
        assertTrue(actions.authorize().success())
        val jar = targetFolder.resolve("VoidAuth-$NEW_VERSION.jar")
        Files.writeString(jar, "x".repeat(JAR_BYTES.length))
        val result = actions.apply()
        assertFalse(result.success(), result.lines().joinToString("\n"))
        assertFalse(Files.exists(VoidAuthUpdateApplier.stageTarget(currentJar)))
        assertEquals("running jar", Files.readString(currentJar))
    }

    @Test
    fun `apply accepts an unchanged verified download`() {
        assertTrue(actions.download().success())
        assertTrue(actions.authorize().success())
        val result = actions.apply()
        assertTrue(result.success(), result.lines().joinToString("\n"))
        assertEquals(JAR_BYTES, Files.readString(VoidAuthUpdateApplier.stageTarget(currentJar)))
    }

    @Test
    fun `an unknown option is refused with the list of the valid ones`() {
        val result = actions.run("confirm-now")
        val text = result.lines().joinToString("\n")
        assertFalse(result.success(), text)
        assertTrue(text.contains("Unknown update option"), text)
        assertTrue(text.contains("status"), text)
        assertTrue(text.contains("confirm"), text)
        // The old bug repeated the status in silence; the answer must name the valid options.
        assertFalse(text.contains("Update available"), text)
    }

    @Test
    fun `help lists every option with a description`() {
        val result = actions.help()
        val text = result.lines().joinToString("\n")
        assertTrue(result.success(), text)
        for (option in listOf("status", "confirm", "download", "authorize", "revoke", "apply")) {
            assertTrue(text.contains(option), "missing option $option in: $text")
        }
    }

    @Test
    fun `the empty option is the status`() {
        val result = actions.run("")
        val text = result.lines().joinToString("\n")
        assertTrue(text.contains("Latest version is"), text)
    }

    private fun respond(exchange: HttpExchange, status: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        exchange.responseHeaders.add("Content-Type", "application/json")
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.use { it.write(bytes) }
        exchange.close()
    }
}
