package dev.voidauth.core

import java.util.Locale

/** Normalizes intercepted command labels without reading or exposing their arguments. */
object VoidAuthCommandLabel {
    @JvmStatic
    fun normalize(raw: String): String {
        val label = raw.substringBefore(' ').lowercase(Locale.ROOT)
        return label.removePrefix("voidauth:")
    }
}
