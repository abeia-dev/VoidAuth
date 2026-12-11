package dev.voidauth.velocity

import com.fasterxml.jackson.core.JsonParser
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory
import com.velocitypowered.api.proxy.ProxyServer
import com.velocitypowered.api.proxy.server.RegisteredServer
import java.io.IOException
import java.nio.file.Path
import java.util.Locale
import java.util.concurrent.Semaphore

/** Startup settings for the proxy itself, separate from the Paper account store. */
internal class VoidAuthVelocitySettings private constructor(
    val identityMode: IdentityMode,
    val maxParallelLookups: Int,
    val bridgeRetrySeconds: Int,
    private val autoTransferServer: String
) {
    enum class IdentityMode { MIXED, ONLINE }

    val lookups = Semaphore(maxParallelLookups)

    fun transferTarget(proxy: ProxyServer, loginServer: String): RegisteredServer? {
        if (autoTransferServer.isEmpty()) return null
        if (autoTransferServer.equals("AUTO", ignoreCase = true)) {
            return if (loginServer.equals("lobby", ignoreCase = true)) null else proxy.getServer("lobby").orElse(null)
        }
        require(!autoTransferServer.equals(loginServer, ignoreCase = true)) {
            "proxy.auto-transfer-server must differ from proxy.login-server"
        }
        return proxy.getServer(autoTransferServer).orElseThrow {
            IllegalArgumentException("proxy.auto-transfer-server is not registered in velocity.toml")
        }
    }

    companion object {
        private val yaml = ObjectMapper(YAMLFactory().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION))

        @JvmStatic
        fun load(path: Path): VoidAuthVelocitySettings {
            val root = try {
                yaml.readTree(path.toFile())
            } catch (_: IOException) {
                // A parser error can include the contents of the bridge secret.
                throw IllegalArgumentException("Cannot read the Velocity config.yml as YAML")
            }
            require(root != null && root.isObject) { "config.yml must contain a YAML mapping" }
            val identity = mapping(root, "identity")
            val proxy = mapping(root, "proxy")
            val bridge = mapping(proxy, "ponte")
            val transfer = proxy?.get("auto-transfer-server")
            require(transfer == null || transfer.isTextual) { "proxy.auto-transfer-server must be a server name, AUTO or ''" }
            val modeNode = identity?.get("mode")
            val mode = when {
                modeNode == null -> IdentityMode.MIXED
                modeNode.isTextual -> when (modeNode.textValue().trim().uppercase(Locale.ROOT)) {
                    "MIXED" -> IdentityMode.MIXED
                    "ONLINE" -> IdentityMode.ONLINE
                    else -> throw IllegalArgumentException("identity.mode must be MIXED or ONLINE")
                }
                else -> throw IllegalArgumentException("identity.mode must be MIXED or ONLINE")
            }
            return VoidAuthVelocitySettings(
                mode,
                integer(identity, "max-parallel-lookups", "identity.max-parallel-lookups", 8, 1..64),
                integer(bridge, "retry-interval-seconds", "proxy.ponte.retry-interval-seconds", 2, 1..10),
                transfer?.textValue()?.trim() ?: "AUTO"
            )
        }

        private fun mapping(parent: JsonNode?, key: String): JsonNode? {
            val node = parent?.get(key) ?: return null
            require(node.isObject) { "$key must be a YAML mapping in config.yml" }
            return node
        }

        private fun integer(parent: JsonNode?, key: String, path: String, default: Int, range: IntRange): Int {
            val node = parent?.get(key) ?: return default
            require(node.isIntegralNumber && node.canConvertToInt() && node.intValue() in range) {
                "$path must be an integer between ${range.first} and ${range.last}"
            }
            return node.intValue()
        }
    }
}
