package dev.voidauth.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class VoidAuthCommandLabelTest {
    @Test
    fun `all supported recovery labels use the same intercepted route`() {
        assertEquals("2fa", VoidAuthCommandLabel.normalize("2fa recover 123456 example example"))
        assertEquals("2fa", VoidAuthCommandLabel.normalize("recovery recover 123456 example example"))
        assertEquals("2fa", VoidAuthCommandLabel.normalize("VOIDAUTH:RECOVERY recover 123456 example example"))
        assertEquals("2fa", VoidAuthCommandLabel.normalize("voidauth:2fa"))
        assertEquals("login", VoidAuthCommandLabel.normalize("LOGIN example"))
        assertEquals("other:recovery", VoidAuthCommandLabel.normalize("other:recovery recover 123456"))
    }
}
