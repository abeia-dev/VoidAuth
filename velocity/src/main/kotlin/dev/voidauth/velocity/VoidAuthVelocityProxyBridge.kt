package dev.voidauth.velocity

import com.velocitypowered.api.event.Subscribe
import com.velocitypowered.api.event.command.CommandExecuteEvent
import com.velocitypowered.api.event.connection.DisconnectEvent
import com.velocitypowered.api.event.connection.LoginEvent
import com.velocitypowered.api.event.connection.PluginMessageEvent
import com.velocitypowered.api.event.player.ServerConnectedEvent
import com.velocitypowered.api.event.player.ServerPreConnectEvent
import com.velocitypowered.api.proxy.Player
import com.velocitypowered.api.proxy.ProxyServer
import com.velocitypowered.api.proxy.ServerConnection
import com.velocitypowered.api.proxy.messages.ChannelMessageSink
import com.velocitypowered.api.proxy.messages.MinecraftChannelIdentifier
import com.velocitypowered.api.proxy.server.RegisteredServer
import dev.voidauth.core.VoidAuthMessageResolver
import dev.voidauth.core.VoidAuthProxyAdmission
import dev.voidauth.core.VoidAuthProxyProof
import java.nio.ByteBuffer
import java.util.Collections
import java.util.IdentityHashMap
import java.util.UUID
import net.kyori.adventure.text.Component
import org.slf4j.Logger

/**
 * Experimental gate that keeps a player on the login backend until that backend confirms the
 * session with a signed proof.
 *
 * The plugin-message channel is not a trusted transport. The challenge travels proxy to backend
 * over the backend connection, and the answer travels backend to proxy over the same connection,
 * so the proxy can check the real origin (`ServerConnection`) and the shared secret at once. Only
 * the login backend knows that secret, therefore a client payload can never unlock a transfer on
 * its own: the proof is bound to the player UUID, to the token of the current connection and to
 * the backend name.
 */
class VoidAuthVelocityProxyBridge(
    private val proxy: ProxyServer,
    private val loginServer: String,
    secret: ByteArray,
    private val logger: Logger,
    @Volatile private var console: VoidAuthMessageResolver,
    private val transferTarget: RegisteredServer? = null
) {
    private val proof = VoidAuthProxyProof(secret)
    private val gate = VoidAuthProxyAdmission(loginServer)

    /** One token per proxy connection; the player object identifies the connection. */
    private val tokens = Collections.synchronizedMap(IdentityHashMap<Player, UUID>())

    fun updateMessages(messages: VoidAuthMessageResolver) {
        console = messages
    }

    /** Issues a fresh token for the connection; a reconnect invalidates the previous one. */
    @Subscribe
    fun onLogin(event: LoginEvent) {
        val player = event.player
        tokens[player] = gate.begin(player.uniqueId)
    }

    /** Sends the signed challenge to the login backend as soon as the player reaches it. */
    @Subscribe
    fun onServerConnected(event: ServerConnectedEvent) {
        if (event.server.serverInfo.name != loginServer) return
        val connection = event.player.currentServer.orElse(null) ?: return
        if (connection.serverInfo.name == loginServer) sendChallenge(event.player, connection)
    }

    /**
     * Sends the challenge again while the backend has not confirmed the session yet.
     *
     * The first challenge can arrive before the backend knows the player, so the proxy repeats it
     * until the answer arrives. The backend treats every valid challenge as the current one.
     */
    fun refresh() {
        for (player in proxy.getAllPlayers()) {
            if (gate.isAuthenticated(player.uniqueId)) continue
            val connection = player.currentServer.orElse(null) ?: continue
            if (connection.serverInfo.name != loginServer) continue
            sendChallenge(player, connection)
        }
    }

    /** Builds and sends the challenge that binds the player, the connection and the backend. */
    private fun sendChallenge(player: Player, server: ChannelMessageSink) {
        val token = tokens[player] ?: return
        val payload = ByteBuffer.allocate(MESSAGE_SIZE)
            .put(CHALLENGE)
            .putLong(token.mostSignificantBits)
            .putLong(token.leastSignificantBits)
            .put(proof.signChallenge(player.uniqueId, token, loginServer))
            .array()
        server.sendPluginMessage(CHANNEL, payload)
    }

    /**
     * Accepts only a correctly signed answer that arrives from the login backend connection of
     * the very same player. Anything else is dropped, and nothing of this channel is relayed to
     * the client.
     */
    @Subscribe
    fun onPluginMessage(event: PluginMessageEvent) {
        if (event.identifier != CHANNEL) return
        val source = event.source as? ServerConnection
        if (source == null) {
            // A client tried to use the channel; it must never reach the backend.
            event.result = PluginMessageEvent.ForwardResult.handled()
            return
        }
        event.result = PluginMessageEvent.ForwardResult.handled()
        if (source.serverInfo.name != loginServer) return
        val player = event.target as? Player ?: return
        if (source.player !== player || player.currentServer.orElse(null) !== source) return
        val data = event.data
        if (data.size != MESSAGE_SIZE || data[0] != RESPONSE) return
        val buffer = ByteBuffer.wrap(data)
        buffer.get()
        val token = UUID(buffer.long, buffer.long)
        val signature = ByteArray(SIGNATURE_SIZE)
        buffer.get(signature)
        val current = tokens[player] ?: return
        if (current != token) return
        if (!gate.authenticated(player.uniqueId, token, loginServer, signature, proof)) return
        logger.info(console.resolve(
                "console.velocity.bridge-player-authenticated",
                java.util.Map.of("player", player.username),
                "%server_name%: {player} authenticated at the login backend; server transfers unlocked"))
        val destination = transferTarget ?: return
        if (!player.isActive || player.currentServer.orElse(null) !== source) return
        player.createConnectionRequest(destination).connectWithIndication()
    }

    /**
     * Cancels the built-in server-switch command while this connection has not
     * completed authentication on the login backend. The name is only shifted once
     * the backend signed the proof; before that the player is still logging in,
     * whatever backend he currently sits on. Authenticated players keep `/server`.
     */
    @Subscribe(priority = Short.MIN_VALUE)
    fun onCommandExecute(event: CommandExecuteEvent) {
        if (!event.result.isAllowed) return
        val player = event.commandSource as? Player ?: return
        if (!isServerSwitchCommand(event.command)) return
        if (isAuthenticated(player)) return
        event.result = CommandExecuteEvent.CommandResult.denied()
        player.sendMessage(Component.text(console.resolve(
            "velocity.transfer-blocked",
            "%server_name%: finish the login on the login server before joining another server."
        )))
    }

    /**
     * Read-only view for the pending-command guard: true while this connection is
     * still logging in (no signed backend proof yet). Authenticated players are
     * never blocked. Returns false when the bridge never saw the connection (the
     * proxy owns login then, not this backend bridge).
     */
    fun isPendingLogin(player: Player): Boolean {
        val token = tokens[player] ?: return false
        return !gate.mayConnect(player.uniqueId, token, "")
    }

    /** True for Velocity's built-in {@code /server} switch (bare label, any case). */
    private fun isServerSwitchCommand(command: String?): Boolean {
        if (command == null) return false
        val label = command.trim().substringBefore(' ').substringBefore('\t')
        return label.equals("server", ignoreCase = true)
    }

    /**
     * Keeps the player on the login backend until the backend confirmed the session.
     * Fails closed: without a signed proof no non-login backend is reachable, so a
     * login server that is down can never fall through to the main server. When the
     * (fallback) login backend is registered the player is parked there; otherwise
     * the connection is refused instead of being waved onto an unauthenticated server.
     */
    @Subscribe(priority = Short.MIN_VALUE)
    fun onServerPreConnect(event: ServerPreConnectEvent) {
        if (!event.result.isAllowed) return
        val player = event.player
        val target = event.result.server.orElse(null)?.serverInfo?.name ?: return
        if (target == loginServer) return
        val token = tokens[player]
        if (token != null && gate.mayConnect(player.uniqueId, token, target)) return
        player.sendMessage(Component.text(console.resolve(
            "velocity.transfer-blocked",
            "%server_name%: finish the login on the login server before joining another server."
        )))
        val fallback = proxy.getServer(loginServer)
        if (fallback.isPresent && event.previousServer == null) {
            event.result = ServerPreConnectEvent.ServerResult.allowed(fallback.get())
        } else {
            event.result = ServerPreConnectEvent.ServerResult.denied()
            // Nothing to park on: the login backend is unreachable or the player is
            // already on a backend but not authenticated — never fall through.
            if (event.previousServer == null) {
                player.disconnect(Component.text(console.resolve(
                    "velocity.transfer-blocked",
                    "%server_name%: finish the login on the login server before joining another server."
                )))
            }
        }
    }

    /** Authentication is bound to this particular Player connection, not only its UUID. */
    fun isAuthenticated(player: Player): Boolean {
        val token = tokens[player] ?: return false
        return gate.mayConnect(player.uniqueId, token, "")
    }

    /** Removes only the connection that ended; a newer connection keeps its own token. */
    @Subscribe
    fun onDisconnect(event: DisconnectEvent) {
        val player = event.player
        val token = tokens.remove(player) ?: return
        gate.disconnect(player.uniqueId, token)
    }

    companion object {
        /** Same channel name as the Paper side of the bridge. */
        const val CHANNEL_NAME = "voidauth:proxy_auth"

        /** Identifier used for the proxy-to-backend traffic. */
        val CHANNEL: MinecraftChannelIdentifier = MinecraftChannelIdentifier.create("voidauth", "proxy_auth")

        /** Channel identifier for the Java callers of the plugin. */
        @JvmStatic
        fun channel(): MinecraftChannelIdentifier = CHANNEL

        /** One type byte, the 16 byte token and the 32 byte signature. */
        const val MESSAGE_SIZE = 49

        private const val SIGNATURE_SIZE = 32
        private const val CHALLENGE: Byte = 1
        private const val RESPONSE: Byte = 2
    }
}
