package dev.voidauth.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID

final class VoidAuthSetupWizardTest {
    @TempDir lateinit var dir: Path

    private val template = """
        # comentario inicial preservado
        language: pt-BR

        # nome do servidor
        server-name: VoidAuth

        authentication:
          # modo de identidade
          identity-mode: AUTO
          login-timeout-seconds: 45
    """.trimIndent() + "\n"

    private fun configFile(extra: String = ""): Path {
        val file = dir.resolve("config.yml")
        Files.writeString(file, template + extra, StandardCharsets.UTF_8)
        return file
    }

    private fun wizard(config: Path = configFile()) = VoidAuthSetupWizard.create(config)

    @Test
    fun `refuses to start without proven identity and keeps no state`() {
        val uuid = UUID.randomUUID()
        val wizard = wizard()
        assertNull(wizard.start(uuid, false))
        assertFalse(wizard.isActive(uuid))
    }

    @Test
    fun `fresh install asks every step in order`() {
        val uuid = UUID.randomUUID()
        val wizard = wizard()
        assertEquals(VoidAuthSetupWizard.Step.WELCOME, wizard.start(uuid, true))
        assertEquals(VoidAuthSetupWizard.Step.SERVER_NAME, wizard.advance(uuid, "start"))
        assertEquals(VoidAuthSetupWizard.Step.LANGUAGE, wizard.advance(uuid, "Meu Servidor"))
        assertEquals(VoidAuthSetupWizard.Step.AUTH_MODE, wizard.advance(uuid, "pt-br")) // case-insensitive
        assertEquals(VoidAuthSetupWizard.Step.AUTH_METHOD, wizard.advance(uuid, "auto"))
        assertEquals(VoidAuthSetupWizard.Step.COMPLETED, wizard.advance(uuid, "chat"))
        assertTrue(wizard.isFinished())
        val saved = Files.readString(dir.resolve("config.yml"), StandardCharsets.UTF_8)
        assertTrue(saved.contains("server-name: Meu Servidor"))
        assertTrue(saved.contains("language: pt-BR"))
        assertTrue(saved.contains("  identity-mode: AUTO"))
        assertTrue(saved.contains("  auth-method: chat"))
        assertTrue(saved.contains("# comentario inicial preservado"), "comments must survive")
        assertTrue(saved.contains("login-timeout-seconds: 45"), "other keys must survive")
    }

    @Test
    fun `explicitly pre-configured values are skipped and never overwritten`() {
        val config = dir.resolve("config.yml")
        Files.writeString(config, template.replace("server-name: VoidAuth", "server-name: ServidorLegal")
            .replace("language: pt-BR", "language: en"), StandardCharsets.UTF_8)
        val uuid = UUID.randomUUID()
        val wizard = VoidAuthSetupWizard.create(config)
        assertEquals(VoidAuthSetupWizard.Step.WELCOME, wizard.start(uuid, true))
        // server name and language were explicitly set: the first question is the identity mode
        assertEquals(VoidAuthSetupWizard.Step.AUTH_MODE, wizard.advance(uuid, "start"))
        assertEquals(VoidAuthSetupWizard.Step.AUTH_METHOD, wizard.advance(uuid, "OFFLINE_ONLY"))
        assertEquals(VoidAuthSetupWizard.Step.COMPLETED, wizard.advance(uuid, "form"))
        val saved = Files.readString(config, StandardCharsets.UTF_8)
        assertTrue(saved.contains("server-name: ServidorLegal"), "pre-configured name must not be overwritten")
        assertTrue(saved.contains("language: en"), "pre-configured language must not be overwritten")
        assertTrue(saved.contains("  identity-mode: OFFLINE_ONLY"))
    }

    @Test
    fun `without dialog support the login-method question is skipped entirely`() {
        val config = configFile()
        val uuid = UUID.randomUUID()
        val wizard = VoidAuthSetupWizard.create(config, false)
        assertFalse(wizard.allowsFormMethod())
        assertEquals(VoidAuthSetupWizard.Step.WELCOME, wizard.start(uuid, true))
        assertEquals(VoidAuthSetupWizard.Step.SERVER_NAME, wizard.advance(uuid, "start"))
        assertEquals(VoidAuthSetupWizard.Step.LANGUAGE, wizard.advance(uuid, "Sem Dialogo"))
        assertEquals(VoidAuthSetupWizard.Step.AUTH_MODE, wizard.advance(uuid, "pt-BR"))
        // No AUTH_METHOD step on servers without dialogs: answering the mode finishes setup.
        assertEquals(VoidAuthSetupWizard.Step.COMPLETED, wizard.advance(uuid, "AUTO"))
        assertTrue(wizard.isFinished())
        val saved = Files.readString(config, StandardCharsets.UTF_8)
        assertFalse(saved.contains("auth-method: form"), "form must never be written without dialog support")
    }

    @Test
    fun `nothing missing means completed immediately and config untouched`() {
        val config = dir.resolve("config.yml")
        Files.writeString(config, template
            .replace("server-name: VoidAuth", "server-name: Custom")
            .replace("language: pt-BR", "language: en")
            .replace("identity-mode: AUTO", "identity-mode: ONLINE")
            + "  auth-method: form\n", StandardCharsets.UTF_8)
        val before = Files.readString(config, StandardCharsets.UTF_8)
        val wizard = VoidAuthSetupWizard.create(config)
        assertEquals(VoidAuthSetupWizard.Step.COMPLETED, wizard.start(UUID.randomUUID(), true))
        assertTrue(wizard.isFinished())
        assertEquals(before, Files.readString(config, StandardCharsets.UTF_8))
    }

    @Test
    fun `progress persists across restarts and resumes`() {
        val config = configFile()
        val uuid = UUID.randomUUID()
        val first = VoidAuthSetupWizard.create(config)
        assertEquals(VoidAuthSetupWizard.Step.WELCOME, first.start(uuid, true))
        assertEquals(VoidAuthSetupWizard.Step.SERVER_NAME, first.advance(uuid, "start"))
        assertEquals(VoidAuthSetupWizard.Step.LANGUAGE, first.advance(uuid, "Persistido"))
        // simulate restart: new instance over the same folder
        val second = VoidAuthSetupWizard.create(config)
        assertFalse(second.isFinished())
        assertTrue(second.isActive(uuid))
        assertEquals(VoidAuthSetupWizard.Step.LANGUAGE, second.start(uuid, true))
        assertEquals(VoidAuthSetupWizard.Step.AUTH_MODE, second.advance(uuid, "en"))
        assertEquals(VoidAuthSetupWizard.Step.AUTH_METHOD, second.advance(uuid, "proxy"))
        assertEquals(VoidAuthSetupWizard.Step.COMPLETED, second.advance(uuid, "form"))
        val third = VoidAuthSetupWizard.create(config)
        assertTrue(third.isFinished())
        assertEquals(VoidAuthSetupWizard.Step.COMPLETED, third.start(UUID.randomUUID(), true))
    }

    @Test
    fun `save failure does not report completion or lose the current step`() {
        val config = configFile()
        val uuid = UUID.randomUUID()
        val wizard = VoidAuthSetupWizard.create(config)
        wizard.start(uuid, true)
        wizard.advance(uuid, "start")
        wizard.advance(uuid, "Persistido")
        wizard.advance(uuid, "en")
        wizard.advance(uuid, "AUTO")
        Files.delete(config)
        assertThrows(IllegalStateException::class.java) { wizard.advance(uuid, "chat") }
        assertFalse(wizard.isFinished())
        assertEquals(VoidAuthSetupWizard.Step.AUTH_METHOD, wizard.start(uuid, true))
    }

    @Test
    fun `failed progress write does not leave an active session`() {
        val wizard = wizard()
        Files.createDirectory(dir.resolve("setup-state.properties.tmp"))
        val uuid = UUID.randomUUID()
        assertThrows(Exception::class.java) { wizard.start(uuid, true) }
        assertFalse(wizard.isActive(uuid))
    }

    @Test
    fun `invalid answers do not advance`() {
        val uuid = UUID.randomUUID()
        val wizard = wizard()
        wizard.start(uuid, true)
        assertNull(wizard.advance(uuid, "whatever"))
        // advance answers the current step and returns the next one to prompt, like every
        // other test in this file asserts (fresh install: "start" leads to SERVER_NAME).
        assertEquals(VoidAuthSetupWizard.Step.SERVER_NAME, wizard.advance(uuid, "start"))
        assertNull(wizard.advance(uuid, "x")) // too short
        assertNull(wizard.advance(uuid, "nome com emoji \uD83D\uDE00"))
        assertEquals(VoidAuthSetupWizard.Step.LANGUAGE, wizard.advance(uuid, "Nome Valido"))
        assertNull(wizard.completedState(uuid))
    }

    @Test
    fun `unknown language and unknown modes are rejected`() {
        val uuid = UUID.randomUUID()
        val wizard = wizard()
        wizard.start(uuid, true)
        wizard.advance(uuid, "start")
        wizard.advance(uuid, "Nome")
        assertNull(wizard.advance(uuid, "xx-XX"))
        assertEquals(VoidAuthSetupWizard.Step.AUTH_MODE, wizard.advance(uuid, "fr"))
        assertNull(wizard.advance(uuid, "NOT_A_MODE"))
        assertEquals(VoidAuthSetupWizard.Step.AUTH_METHOD, wizard.advance(uuid, "MIXED"))
        assertNull(wizard.advance(uuid, "carrier-pigeon"))
        assertEquals(VoidAuthSetupWizard.Step.COMPLETED, wizard.advance(uuid, "form"))
    }

    @Test
    fun `wizard never touches permissions or ops in config`() {
        val config = dir.resolve("config.yml")
        Files.writeString(config, template + "permissions:\n  voidauth.admin: true\n", StandardCharsets.UTF_8)
        val before = Files.readString(config, StandardCharsets.UTF_8)
        val uuid = UUID.randomUUID()
        val wizard = VoidAuthSetupWizard.create(config)
        wizard.start(uuid, true)
        wizard.advance(uuid, "start")
        wizard.advance(uuid, "Nome")
        wizard.advance(uuid, "en")
        wizard.advance(uuid, "AUTO")
        wizard.advance(uuid, "chat")
        val after = Files.readString(config, StandardCharsets.UTF_8)
        assertTrue(after.contains("permissions:\n  voidauth.admin: true\n"), "permission blocks must be untouched")
        assertFalse(after.contains("ops:"), "the wizard must never write an ops section")
        assertNotNull(wizard.completedState(uuid))
    }
}
