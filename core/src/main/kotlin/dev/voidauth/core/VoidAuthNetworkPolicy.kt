package dev.voidauth.core

/** A configuration error that can be shown to an operator without disclosing a forwarding key. */
class VoidAuthNetworkConfigurationException(message: String) : IllegalStateException(message)

/**
 * Requires proxy identity mode when a supported forwarding implementation is active.
 *
 * This validates explicit platform configuration, not a player's address or an inferred topology.
 * A server behind an undetectable TCP proxy still requires deliberate operator configuration.
 */
object VoidAuthNetworkPolicy {
    @JvmStatic
    fun validatePaper(
        mode: VoidAuthIdentityMode,
        velocityEnabled: Boolean,
        velocitySecretPresent: Boolean,
        legacyBungeeEnabled: Boolean
    ) {
        if (legacyBungeeEnabled) {
            throw VoidAuthNetworkConfigurationException(
                "Legacy BungeeCord forwarding was detected. VoidAuth requires Velocity modern forwarding; " +
                    "disable settings.bungeecord and configure modern forwarding before restarting."
            )
        }
        validateMode(mode, velocityEnabled, "Paper Velocity modern forwarding")
        if (mode == VoidAuthIdentityMode.PROXY && !velocitySecretPresent) {
            throw VoidAuthNetworkConfigurationException(
                "Paper Velocity forwarding needs a nonempty forwarding secret. Configure it before restarting."
            )
        }
    }

    @JvmStatic
    fun validateFabric(mode: VoidAuthIdentityMode, fabricProxyLiteLoaded: Boolean) {
        validateMode(mode, fabricProxyLiteLoaded, "FabricProxy-Lite")
    }

    private fun validateMode(mode: VoidAuthIdentityMode, detected: Boolean, source: String) {
        if (detected && mode != VoidAuthIdentityMode.PROXY) {
            throw VoidAuthNetworkConfigurationException(
                "$source is active. Set authentication.identity-mode: NETWORK (or PROXY) " +
                    "in the VoidAuth config.yml and restart."
            )
        }
        if (!detected && mode == VoidAuthIdentityMode.PROXY) {
            throw VoidAuthNetworkConfigurationException(
                "VoidAuth NETWORK mode requires $source. Configure it before restarting."
            )
        }
    }
}
