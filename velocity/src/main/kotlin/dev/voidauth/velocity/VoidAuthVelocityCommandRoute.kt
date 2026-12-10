package dev.voidauth.velocity

import java.util.Locale

/** Distinguishes Paper administration from commands implemented by the proxy itself. */
object VoidAuthVelocityCommandRoute {
    private val backendCommands = setOf(
        "debug", "admin", "verify", "forcelogin", "delete", "unregister",
        "dupeip", "register", "changepass", "export", "import", "setup"
    )

    @JvmStatic
    fun isBackendCommand(arguments: Array<String>): Boolean =
        arguments.isNotEmpty() && arguments[0].lowercase(Locale.ROOT) in backendCommands
}
