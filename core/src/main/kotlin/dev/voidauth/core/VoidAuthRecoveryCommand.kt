package dev.voidauth.core

import java.util.Locale

/** Parses the two player commands without storing any codes or passwords. */
object VoidAuthRecoveryCommand {
    enum class Action { SETUP, CONFIRM, CANCEL, RECOVER }

    @JvmStatic
    fun action(label: String, parts: Array<String>): Action? {
        if (parts.drop(1).any(String::isBlank)) return null
        if (label == "recovery") return Action.RECOVER.takeIf { parts.size == 4 }
        if (label != "2fa") return null
        return when (parts.getOrNull(1)?.lowercase(Locale.ROOT)) {
            "setup" -> Action.SETUP.takeIf { parts.size == 2 }
            "confirm" -> Action.CONFIRM.takeIf { parts.size == 3 }
            "cancel" -> Action.CANCEL.takeIf { parts.size in 2..3 }
            else -> null
        }
    }

    @JvmStatic
    fun usageKey(label: String, parts: Array<String>): String =
        if (label == "recovery" || parts.getOrNull(1).equals("recover", ignoreCase = true)) "usage-recovery"
        else "usage-2fa"
}
