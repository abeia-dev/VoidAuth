package dev.voidauth.bukkit

import dev.voidauth.core.VoidAuthProxyProof
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.function.Predicate
import org.bukkit.Bukkit
import org.bukkit.entity.Player
import org.bukkit.plugin.java.JavaPlugin
import org.bukkit.plugin.messaging.PluginMessageListener
import org.bukkit.scheduler.BukkitTask

/**
 * Receives proxy challenges and answers only after the Paper session is authenticated.
 * The Velocity adapter must consume this channel and validate the actual backend connection.
 */
class VoidAuthPaperProxyBridge(
    private val plugin: JavaPlugin,
    secret: ByteArray,
    private val backend: String,
    private val authenticated: Predicate<UUID>
) : PluginMessageListener, AutoCloseable {
    private data class Challenge(val token: UUID, val expiresAt: Long)

    private val proof = VoidAuthProxyProof(secret)
    private val pending = ConcurrentHashMap<UUID, Challenge>()
    private val task: BukkitTask

    init {
        require(backend.isNotBlank())
        plugin.server.messenger.registerIncomingPluginChannel(plugin, CHANNEL, this)
        plugin.server.messenger.registerOutgoingPluginChannel(plugin, CHANNEL)
        task = Bukkit.getScheduler().runTaskTimer(plugin, Runnable { flush() }, 1L, 10L)
    }

    override fun onPluginMessageReceived(channel: String, player: Player, message: ByteArray) {
        if (channel != CHANNEL || message.size != MESSAGE_SIZE || message[0] != CHALLENGE) return
        val data = ByteBuffer.wrap(message)
        data.get()
        val token = UUID(data.long, data.long)
        val signature = ByteArray(SIGNATURE_SIZE)
        data.get(signature)
        if (!proof.verifyChallenge(player.uniqueId, token, backend, signature)) return
        pending[player.uniqueId] = Challenge(token, System.currentTimeMillis() + EXPIRY_MILLIS)
        flush()
    }

    private fun flush() {
        val now = System.currentTimeMillis()
        pending.forEach { (id, challenge) ->
            val player = Bukkit.getPlayer(id)
            if (challenge.expiresAt <= now || player == null || !player.isOnline) {
                pending.remove(id, challenge)
            } else if (authenticated.test(id) && pending.remove(id, challenge)) {
                val signature = proof.sign(id, challenge.token, backend)
                val payload = ByteBuffer.allocate(MESSAGE_SIZE)
                    .put(RESPONSE)
                    .putLong(challenge.token.mostSignificantBits)
                    .putLong(challenge.token.leastSignificantBits)
                    .put(signature).array()
                player.sendPluginMessage(plugin, CHANNEL, payload)
            }
        }
    }

    override fun close() {
        task.cancel()
        pending.clear()
        plugin.server.messenger.unregisterIncomingPluginChannel(plugin, CHANNEL, this)
        plugin.server.messenger.unregisterOutgoingPluginChannel(plugin, CHANNEL)
    }

    companion object {
        const val CHANNEL = "voidauth:proxy_auth"
        const val MESSAGE_SIZE = 49
        private const val SIGNATURE_SIZE = 32
        private const val EXPIRY_MILLIS = 60_000L
        private const val CHALLENGE: Byte = 1
        private const val RESPONSE: Byte = 2
    }
}
