package dev.voidauth.core

import java.nio.file.Files
import java.nio.file.Path
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class VoidAuthNetworkPolicyTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `network is an alias for proxy without changing the configuration`() {
        val file = directory.resolve("config.yml")
        val content = "authentication:\n  identity-mode: NETWORK\n"
        Files.writeString(file, content)
        assertEquals(VoidAuthIdentityMode.PROXY, VoidAuthIdentityMode.load(file))
        assertEquals(content, Files.readString(file))
    }

    @Test
    fun `paper requires network mode for modern forwarding and a nonempty secret`() {
        for (mode in listOf(VoidAuthIdentityMode.MIXED, VoidAuthIdentityMode.OFFLINE_ONLY, VoidAuthIdentityMode.ONLINE)) {
            val failure = assertThrows(VoidAuthNetworkConfigurationException::class.java) {
                VoidAuthNetworkPolicy.validatePaper(mode, true, true, false)
            }
            assertTrue(failure.message!!.contains("identity-mode: NETWORK"))
            VoidAuthNetworkPolicy.validatePaper(mode, false, false, false)
        }
        VoidAuthNetworkPolicy.validatePaper(VoidAuthIdentityMode.PROXY, true, true, false)
        assertThrows(VoidAuthNetworkConfigurationException::class.java) {
            VoidAuthNetworkPolicy.validatePaper(VoidAuthIdentityMode.PROXY, false, false, false)
        }
        assertThrows(VoidAuthNetworkConfigurationException::class.java) {
            VoidAuthNetworkPolicy.validatePaper(VoidAuthIdentityMode.PROXY, true, false, false)
        }
    }

    @Test
    fun `legacy bungee forwarding is rejected rather than silently trusted`() {
        for (mode in VoidAuthIdentityMode.entries) {
            assertThrows(VoidAuthNetworkConfigurationException::class.java) {
                VoidAuthNetworkPolicy.validatePaper(mode, true, true, true)
            }
        }
    }

    @Test
    fun `fabric requires network mode when FabricProxy Lite is active`() {
        for (mode in listOf(VoidAuthIdentityMode.MIXED, VoidAuthIdentityMode.OFFLINE_ONLY, VoidAuthIdentityMode.ONLINE)) {
            val failure = assertThrows(VoidAuthNetworkConfigurationException::class.java) {
                VoidAuthNetworkPolicy.validateFabric(mode, true)
            }
            assertTrue(failure.message!!.contains("identity-mode: NETWORK"))
            VoidAuthNetworkPolicy.validateFabric(mode, false)
        }
        VoidAuthNetworkPolicy.validateFabric(VoidAuthIdentityMode.PROXY, true)
        assertThrows(VoidAuthNetworkConfigurationException::class.java) {
            VoidAuthNetworkPolicy.validateFabric(VoidAuthIdentityMode.PROXY, false)
        }
    }

    @Test
    fun `rejected detection never rewrites the configured mode`() {
        val file = directory.resolve("config.yml")
        val content = "authentication:\n  identity-mode: AUTO\n"
        Files.writeString(file, content)
        val mode = VoidAuthIdentityMode.load(file)
        assertThrows(VoidAuthNetworkConfigurationException::class.java) {
            VoidAuthNetworkPolicy.validatePaper(mode, true, true, false)
        }
        assertEquals(content, Files.readString(file))
    }
}
