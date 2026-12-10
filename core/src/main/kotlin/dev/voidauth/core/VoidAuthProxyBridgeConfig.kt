package dev.voidauth.core

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory
import com.fasterxml.jackson.core.JsonParser
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64

/**
 * Strict shared configuration for the Velocity/Paper authentication bridge.
 *
 * A malformed configuration is an error, not an instruction to disable protection. The
 * environment overrides individual YAML values and remains compatible with older installations.
 */
class VoidAuthProxyBridgeConfig private constructor(
    private val active: Boolean,
    private val backend: String,
    private val key: ByteArray
) {
    fun enabled(): Boolean = active

    fun loginServer(): String = backend

    /** Returns a copy so callers can erase their temporary key after creating the bridge. */
    fun secret(): ByteArray = key.copyOf()

    override fun toString(): String =
        "VoidAuthProxyBridgeConfig[enabled=$active, loginServer=$backend, secret=(redacted)]"

    companion object {
        private const val SECRET_ENV = "VOIDAUTH_EXPERIMENTAL_PROXY_SECRET"
        private const val BACKEND_ENV = "VOIDAUTH_EXPERIMENTAL_LOGIN_SERVER"

        @JvmStatic
        fun load(file: Path, dataDirectory: Path, environment: Map<String, String>): VoidAuthProxyBridgeConfig {
            val root = try {
                ObjectMapper(YAMLFactory().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION))
                    .readTree(file.toFile())
            } catch (ex: Exception) {
                // Parser exceptions may contain the YAML source, including an inline secret.
                throw IllegalArgumentException("Cannot read the proxy bridge configuration")
            }
            require(root != null && root.isObject) { "The configuration must be a YAML mapping" }
            val proxy = mapping(root, "proxy")
            val bridge = mapping(proxy, "ponte")
            val configuredEnabled = boolean(bridge, "habilitado", false)
            val envSecret = environment[SECRET_ENV]?.trim()?.takeIf { it.isNotEmpty() }
            val envBackend = environment[BACKEND_ENV]?.trim()?.takeIf { it.isNotEmpty() }
            val enabled = configuredEnabled || envSecret != null || envBackend != null
            val backend = envBackend ?: text(proxy, "login-server", "login").trim()
            require(backend.isNotEmpty() && backend.toByteArray(Charsets.UTF_8).size <= 255) {
                "Invalid proxy login server name"
            }
            if (!enabled) return VoidAuthProxyBridgeConfig(false, backend, ByteArray(0))

            val secretFile = text(bridge, "segredo-arquivo", "").trim()
            val encoded = envSecret ?: if (secretFile.isNotEmpty()) {
                try {
                    Files.readString(dataDirectory.resolve(secretFile)).trim()
                } catch (ex: Exception) {
                    throw IllegalArgumentException("Cannot read the configured proxy bridge secret file")
                }
            } else {
                text(bridge, "segredo", "").trim()
            }
            val key = try {
                Base64.getDecoder().decode(encoded)
            } catch (ex: IllegalArgumentException) {
                throw IllegalArgumentException("The proxy bridge secret must be valid Base64")
            }
            require(key.size >= 32) { "The proxy bridge secret must contain at least 32 bytes" }
            return VoidAuthProxyBridgeConfig(true, backend, key)
        }

        private fun mapping(parent: JsonNode?, name: String): JsonNode? {
            val node = parent?.get(name) ?: return null
            require(node.isObject) { "The proxy bridge configuration contains an invalid mapping" }
            return node
        }

        private fun text(parent: JsonNode?, name: String, default: String): String {
            val node = parent?.get(name) ?: return default
            require(node.isTextual) { "The proxy bridge configuration contains an invalid text value" }
            return node.textValue()
        }

        private fun boolean(parent: JsonNode?, name: String, default: Boolean): Boolean {
            val node = parent?.get(name) ?: return default
            require(node.isBoolean) { "The proxy bridge switch must be true or false" }
            return node.booleanValue()
        }
    }
}
