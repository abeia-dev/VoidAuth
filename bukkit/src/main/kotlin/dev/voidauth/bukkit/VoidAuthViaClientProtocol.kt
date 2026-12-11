package dev.voidauth.bukkit

import java.lang.reflect.Method
import java.util.UUID
import org.bukkit.plugin.PluginManager

/** ViaVersion may have translated the handshake by the time PacketEvents sees it. */
class VoidAuthViaClientProtocol private constructor(
    private val api: Any,
    private val playerVersion: Method
) {
    fun get(uuid: UUID?): Int? {
        if (uuid == null) return null
        return try {
            (playerVersion.invoke(api, uuid) as? Int)?.takeIf { it > 0 }
        } catch (_: ReflectiveOperationException) {
            null
        }
    }

    companion object {
        @JvmStatic
        fun load(plugins: PluginManager): VoidAuthViaClientProtocol? {
            val via = plugins.getPlugin("ViaVersion")?.takeIf { it.isEnabled } ?: return null
            val loader = via.javaClass.classLoader
            val entry = Class.forName("com.viaversion.viaversion.api.Via", false, loader)
            val apiType = Class.forName("com.viaversion.viaversion.api.ViaAPI", false, loader)
            return VoidAuthViaClientProtocol(entry.getMethod("getAPI").invoke(null),
                apiType.getMethod("getPlayerVersion", UUID::class.java))
        }
    }
}
