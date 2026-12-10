package dev.voidauth.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

final class VoidAuthUiModeTest {
    @TempDir lateinit var dir: Path

    private fun config(body: String): Path {
        val file = dir.resolve("config.yml")
        Files.writeString(file, body)
        return file
    }

    @Test
    fun `missing key defaults to form`() {
        assertEquals(VoidAuthUiMode.FORM, VoidAuthUiMode.load(config("authentication:\n  identity-mode: AUTO\n")))
    }

    @Test
    fun `form and dialog map to FORM, chat maps to CHAT, case-insensitive`() {
        assertEquals(VoidAuthUiMode.FORM, VoidAuthUiMode.load(config("authentication:\n  auth-method: form\n")))
        assertEquals(VoidAuthUiMode.FORM, VoidAuthUiMode.load(config("authentication:\n  auth-method: Dialog\n")))
        assertEquals(VoidAuthUiMode.CHAT, VoidAuthUiMode.load(config("authentication:\n  auth-method: CHAT\n")))
    }

    @Test
    fun `unknown value is rejected`() {
        assertThrows(java.io.IOException::class.java) {
            VoidAuthUiMode.load(config("authentication:\n  auth-method: smoke-signals\n"))
        }
    }

    @Test
    fun `non-textual value is rejected`() {
        assertThrows(java.io.IOException::class.java) {
            VoidAuthUiMode.load(config("authentication:\n  auth-method: 42\n"))
        }
    }
}
