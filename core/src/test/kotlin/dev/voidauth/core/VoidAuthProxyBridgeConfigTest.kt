package dev.voidauth.core

import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class VoidAuthProxyBridgeConfigTest {
    @TempDir
    lateinit var directory: Path

    private val secret = ByteArray(32) { it.toByte() }
    private val encoded = Base64.getEncoder().encodeToString(secret)

    private fun load(yaml: String, environment: Map<String, String> = emptyMap()): VoidAuthProxyBridgeConfig {
        val file = directory.resolve("config.yml")
        Files.writeString(file, yaml)
        return VoidAuthProxyBridgeConfig.load(file, directory, environment)
    }

    @Test
    fun `disabled bridge does not require a secret`() {
        val config = load("proxy:\n  ponte:\n    habilitado: false\n")
        assertFalse(config.enabled())
        assertEquals("login", config.loginServer())
        assertArrayEquals(ByteArray(0), config.secret())
    }

    @Test
    fun `configured key is copied and never printed`() {
        val config = load("proxy:\n  login-server: auth\n  ponte:\n    habilitado: true\n    segredo: '$encoded'\n")
        assertTrue(config.enabled())
        assertEquals("auth", config.loginServer())
        assertArrayEquals(secret, config.secret())
        config.secret().fill(0)
        assertArrayEquals(secret, config.secret())
        assertFalse(config.toString().contains(encoded))
    }

    @Test
    fun `secret file overrides inline secret and environment overrides both`() {
        Files.writeString(directory.resolve("bridge.key"), encoded)
        val yaml = "proxy:\n  ponte:\n    habilitado: true\n    segredo: invalid\n    segredo-arquivo: bridge.key\n"
        assertArrayEquals(secret, load(yaml).secret())
        val other = ByteArray(32) { 42 }
        val env = mapOf(
            "VOIDAUTH_EXPERIMENTAL_PROXY_SECRET" to Base64.getEncoder().encodeToString(other),
            "VOIDAUTH_EXPERIMENTAL_LOGIN_SERVER" to "custom"
        )
        val config = load(yaml, env)
        assertArrayEquals(other, config.secret())
        assertEquals("custom", config.loginServer())
    }

    @Test
    fun `old environment settings enable bridge without YAML section`() {
        val config = load(
            "language: en\n",
            mapOf("VOIDAUTH_EXPERIMENTAL_PROXY_SECRET" to encoded, "VOIDAUTH_EXPERIMENTAL_LOGIN_SERVER" to "auth")
        )
        assertTrue(config.enabled())
        assertEquals("auth", config.loginServer())
    }

    @Test
    fun `invalid or missing enabled secrets and malformed sections are errors`() {
        val invalid = listOf(
            "proxy:\n  ponte:\n    habilitado: true\n",
            "proxy:\n  ponte:\n    habilitado: true\n    segredo: invalid!\n",
            "proxy:\n  ponte:\n    habilitado: true\n    segredo: YWJj\n",
            "proxy:\n  ponte:\n    habilitado: true\n    segredo-arquivo: missing\n",
            "proxy: [broken]\n",
            "proxy:\n  ponte:\n    habilitado: 'true'\n",
            "proxy:\n  ponte:\n    habilitado: true\n    habilitado: false\n",
            "proxy: [broken\n"
        )
        invalid.forEach { yaml ->
            assertThrows(IllegalArgumentException::class.java, { load(yaml) }, yaml)
        }
    }

    @Test
    fun `missing configuration is an error`() {
        assertThrows(IllegalArgumentException::class.java) {
            VoidAuthProxyBridgeConfig.load(directory.resolve("missing.yml"), directory, emptyMap())
        }
    }
}
