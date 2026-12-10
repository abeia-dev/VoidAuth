package dev.voidauth.bukkit

import dev.voidauth.core.VoidAuthIdentityMode
import dev.voidauth.core.VoidAuthNetworkConfigurationException
import dev.voidauth.core.VoidAuthNetworkPolicy

/** Reads Paper 26.3's actual proxy settings rather than inferring a proxy from an IP address. */
object VoidAuthPaperNetworkDetection {
    @JvmStatic
    fun validate(mode: VoidAuthIdentityMode) {
        val forwarding = try {
            val globalClass = Class.forName("io.papermc.paper.configuration.GlobalConfiguration")
            val global = globalClass.getMethod("get").invoke(null)
            val proxies = globalClass.getField("proxies").get(global)
            val velocity = proxies.javaClass.getField("velocity").get(proxies)
            val enabled = velocity.javaClass.getField("enabled").getBoolean(velocity)
            val secret = velocity.javaClass.getField("secret").get(velocity) as? String
            val legacy = Class.forName("org.spigotmc.SpigotConfig").getField("bungee").getBoolean(null)
            Triple(enabled, !secret.isNullOrBlank(), legacy)
        } catch (ex: Exception) {
            throw VoidAuthNetworkConfigurationException(
                "Paper proxy settings could not be checked. VoidAuth stopped to protect accounts."
            )
        }
        VoidAuthNetworkPolicy.validatePaper(mode, forwarding.first, forwarding.second, forwarding.third)
    }
}
