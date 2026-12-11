package dev.voidauth.core

import java.nio.file.Files
import java.nio.file.Path
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class VoidAuthLocalizedPrefixTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `all languages use configured name and standard separator for prefixes and usage`() {
        for (language in VoidAuthI18n.LANGUAGES) {
            Files.writeString(directory.resolve("config.yml"), "language: $language\nserver-name: Example\n")
            val i18n = VoidAuthI18n.load(directory)
            val usage = i18n.get("usage-command", mapOf("usage" to "/voidauth status"))
            assertTrue(usage.startsWith("Example » "), "$language: $usage")
            assertTrue(usage.contains("/voidauth status"), language)
            val prompt = i18n.get("account-login-prompt")
            assertTrue(prompt.startsWith("Example » "), "$language: $prompt")
        }
    }

    @Test
    fun `legacy prefix normalization leaves ordinary message content intact`() {
        assertEquals("Example » message", VoidAuthI18n.expandServerName("VoidAuth：message", "Example"))
        assertEquals("Use VoidAuth: as a label", VoidAuthI18n.expandServerName("Use VoidAuth: as a label", "Example"))
    }
}
