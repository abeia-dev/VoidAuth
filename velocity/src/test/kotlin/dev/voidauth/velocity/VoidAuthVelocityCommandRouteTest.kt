package dev.voidauth.velocity

import java.util.Locale
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class VoidAuthVelocityCommandRouteTest {
    @Test
    fun `paper administration stays available through the proxy`() {
        listOf("import", "export", "setup", "register", "changepass", "admin", "verify", "debug").forEach {
            assertTrue(VoidAuthVelocityCommandRoute.isBackendCommand(arrayOf(it.uppercase(Locale.ROOT), "example")), it)
        }
    }

    @Test
    fun `proxy commands and unknown commands are not forwarded as paper administration`() {
        assertFalse(VoidAuthVelocityCommandRoute.isBackendCommand(emptyArray()))
        listOf("status", "reload", "help", "update", "unknown").forEach {
            assertFalse(VoidAuthVelocityCommandRoute.isBackendCommand(arrayOf(it)), it)
        }
    }
}
