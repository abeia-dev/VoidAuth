package dev.voidauth.core

import dev.voidauth.core.VoidAuthRecoveryCommand.Action
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class VoidAuthRecoveryCommandTest {
    @Test
    fun `recovery and authenticator enrollment accept different arguments`() {
        assertEquals(Action.RECOVER, action("voidauth:recovery 123456 new-password new-password"))
        assertEquals(Action.SETUP, action("2fa setup"))
        assertEquals(Action.CONFIRM, action("2fa confirm 123456"))
        assertEquals(Action.CANCEL, action("2fa cancel TestPlayer"))
        assertNull(action("2fa recover 123456 new-password new-password"))
        assertNull(action("recovery setup"))
        assertNull(action("recovery 123456 new-password "))
        assertNull(action("recovery 123456 new-password new-password extra"))
    }

    private fun action(raw: String): Action? =
        VoidAuthRecoveryCommand.action(VoidAuthCommandLabel.normalize(raw), raw.split(' ').toTypedArray())
}
