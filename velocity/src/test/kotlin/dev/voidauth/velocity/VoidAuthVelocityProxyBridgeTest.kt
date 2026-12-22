package dev.voidauth.velocity

import com.velocitypowered.api.event.command.CommandExecuteEvent
import com.velocitypowered.api.event.connection.LoginEvent
import com.velocitypowered.api.event.connection.PluginMessageEvent
import com.velocitypowered.api.event.player.ServerPreConnectEvent
import com.velocitypowered.api.proxy.ConnectionRequestBuilder
import com.velocitypowered.api.proxy.Player
import com.velocitypowered.api.proxy.ProxyServer
import com.velocitypowered.api.proxy.ServerConnection
import com.velocitypowered.api.proxy.server.RegisteredServer
import com.velocitypowered.api.proxy.server.ServerInfo
import dev.voidauth.core.VoidAuthMessageResolver
import java.lang.reflect.Proxy
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.util.Optional
import java.util.UUID
import java.util.concurrent.CompletableFuture
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.slf4j.LoggerFactory

class VoidAuthVelocityProxyBridgeTest {
    private inline fun <reified T> stub(noinline call: (String, Array<out Any?>) -> Any?): T {
        val value = Proxy.newProxyInstance(T::class.java.classLoader, arrayOf(T::class.java)) { self, method, args ->
            when (method.name) {
                "equals" -> self === args?.get(0)
                "hashCode" -> System.identityHashCode(self)
                "toString" -> "stub:${T::class.java.simpleName}"
                else -> call(method.name, args ?: emptyArray())
            }
        }
        return T::class.java.cast(value)
    }

    private inner class Fixture(transferAutomatically: Boolean = false) {
        val id: UUID = UUID.randomUUID()
        val key = ByteArray(32) { 7 }
        var connection: ServerConnection? = null
        var challenge: ByteArray? = null
        var disconnected = false
        val automaticTransfers = mutableListOf<RegisteredServer>()
        val login = server("login")
        val lobby = server("lobby")
        val player: Player = stub { method, args ->
            when (method) {
                "getUniqueId" -> id
                "getUsername" -> "VaTest"
                "getCurrentServer" -> Optional.ofNullable(connection)
                "isActive" -> !disconnected
                "createConnectionRequest" -> stub<ConnectionRequestBuilder> { operation, _ ->
                    if (operation != "connectWithIndication") return@stub null
                    automaticTransfers.add(args[0] as RegisteredServer)
                    CompletableFuture.completedFuture(true)
                }
                "disconnect" -> { disconnected = true; null }
                else -> null
            }
        }
        val actualConnection: ServerConnection = stub { method, args ->
            when (method) {
                "getPlayer" -> player
                "getServerInfo" -> login.serverInfo
                "getServer" -> login
                "sendPluginMessage" -> { challenge = (args[1] as ByteArray).copyOf(); true }
                else -> null
            }
        }
        val proxy: ProxyServer = stub { method, args ->
            when (method) {
                "getServer" -> Optional.ofNullable(if (args[0] == "login") login else null)
                "getAllPlayers" -> listOf(player)
                else -> null
            }
        }
        val bridge = VoidAuthVelocityProxyBridge(
            proxy, "login", key, LoggerFactory.getLogger("bridge-test"), VoidAuthMessageResolver.englishOnly(),
            if (transferAutomatically) lobby else null
        )

        private fun server(name: String): RegisteredServer = stub { method, _ ->
            if (method == "getServerInfo") ServerInfo(name, InetSocketAddress("127.0.0.1", 25565)) else null
        }

        fun start(): UUID {
            bridge.onLogin(LoginEvent(player))
            connection = actualConnection
            bridge.refresh()
            val buffer = ByteBuffer.wrap(requireNotNull(challenge))
            assertEquals(1, buffer.get().toInt())
            return UUID(buffer.long, buffer.long)
        }

        fun response(token: UUID): ByteArray {
            val domain = "VoidAuth/proxy-auth/v1\u0000".toByteArray(Charsets.US_ASCII)
            val backend = "login".toByteArray(Charsets.UTF_8)
            val signed = ByteBuffer.allocate(domain.size + 1 + 16 + 16 + 2 + backend.size)
                .put(domain).put(2.toByte())
                .putLong(id.mostSignificantBits).putLong(id.leastSignificantBits)
                .putLong(token.mostSignificantBits).putLong(token.leastSignificantBits)
                .putShort(backend.size.toShort()).put(backend).array()
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return ByteBuffer.allocate(49)
                .put(2.toByte())
                .putLong(token.mostSignificantBits)
                .putLong(token.leastSignificantBits)
                .put(mac.doFinal(signed))
                .array()
        }

        fun transfer(previous: RegisteredServer? = login): ServerPreConnectEvent =
            ServerPreConnectEvent(player, lobby, previous).also(bridge::onServerPreConnect)
    }

    @Test
    fun `unvalidated configuration blocks connections without overriding earlier denial`() {
        val f = Fixture()
        val guard = VoidAuthVelocityBridgeGuard()
        val event = ServerPreConnectEvent(f.player, f.login, null)
        guard.onServerPreConnect(event)
        assertFalse(event.result.isAllowed)
        assertTrue(f.disconnected)
        guard.open()
        val opened = ServerPreConnectEvent(f.player, f.login, null)
        guard.onServerPreConnect(opened)
        assertTrue(opened.result.isAllowed)
        opened.result = ServerPreConnectEvent.ServerResult.denied()
        guard.onServerPreConnect(opened)
        assertFalse(opened.result.isAllowed)
    }

    @Test
    fun `transfer gate checks the effective target and respects prior denials`() {
        val f = Fixture()
        f.start()
        assertFalse(f.transfer().result.isAllowed)
        val initial = f.transfer(null)
        assertEquals(f.login, initial.result.server.orElseThrow())
        val redirected = ServerPreConnectEvent(f.player, f.login, null)
        redirected.result = ServerPreConnectEvent.ServerResult.allowed(f.lobby)
        f.bridge.onServerPreConnect(redirected)
        assertEquals(f.login, redirected.result.server.orElseThrow())
        val denied = ServerPreConnectEvent(f.player, f.lobby, null)
        denied.result = ServerPreConnectEvent.ServerResult.denied()
        f.bridge.onServerPreConnect(denied)
        assertFalse(denied.result.isAllowed)
    }

    @Test
    fun `an authenticated connection is sent to the lobby exactly once`() {
        val f = Fixture(transferAutomatically = true)
        val token = f.start()
        val response = f.response(token)
        assertFalse(f.transfer().result.isAllowed)
        f.bridge.onPluginMessage(PluginMessageEvent(f.player, f.player, VoidAuthVelocityProxyBridge.CHANNEL, response))
        assertTrue(f.automaticTransfers.isEmpty())

        repeat(2) {
            f.bridge.onPluginMessage(
                PluginMessageEvent(f.actualConnection, f.player, VoidAuthVelocityProxyBridge.CHANNEL, response)
            )
        }
        assertEquals(listOf(f.lobby), f.automaticTransfers)
    }

    @Test
    fun `server command is blocked while logging in and allowed after authentication`() {
        val f = Fixture()
        val token = f.start()
        assertTrue(f.bridge.isPendingLogin(f.player))
        val blocked = CommandExecuteEvent(f.player, "server lobby")
        f.bridge.onCommandExecute(blocked)
        assertFalse(blocked.result.isAllowed)
        val upper = CommandExecuteEvent(f.player, "SERVER lobby")
        f.bridge.onCommandExecute(upper)
        assertFalse(upper.result.isAllowed)
        val other = CommandExecuteEvent(f.player, "spawn")
        f.bridge.onCommandExecute(other)
        assertTrue(other.result.isAllowed)
        val response = f.response(token)
        f.bridge.onPluginMessage(PluginMessageEvent(f.actualConnection, f.player, VoidAuthVelocityProxyBridge.CHANNEL, response))
        assertTrue(f.bridge.isAuthenticated(f.player))
        assertFalse(f.bridge.isPendingLogin(f.player))
        val allowed = CommandExecuteEvent(f.player, "server lobby")
        f.bridge.onCommandExecute(allowed)
        assertTrue(allowed.result.isAllowed)
    }

    @Test
    fun `only current login backend can authenticate and reconnect invalidates proof`() {
        val f = Fixture()
        val token = f.start()
        val response = f.response(token)
        val clientAttempt = PluginMessageEvent(f.player, f.player, VoidAuthVelocityProxyBridge.CHANNEL, response)
        f.bridge.onPluginMessage(clientAttempt)
        assertFalse(clientAttempt.result.isAllowed)
        assertFalse(f.bridge.isAuthenticated(f.player))

        val wrongConnection: ServerConnection = stub { method, _ ->
            when (method) {
                "getPlayer" -> f.player
                "getServerInfo" -> f.login.serverInfo
                else -> null
            }
        }
        val wrong = PluginMessageEvent(wrongConnection, f.player, VoidAuthVelocityProxyBridge.CHANNEL, response)
        f.bridge.onPluginMessage(wrong)
        assertFalse(wrong.result.isAllowed)
        assertFalse(f.bridge.isAuthenticated(f.player))

        val tampered = response.copyOf()
        tampered[tampered.lastIndex] = (tampered.last().toInt() xor 1).toByte()
        val forged = PluginMessageEvent(f.actualConnection, f.player, VoidAuthVelocityProxyBridge.CHANNEL, tampered)
        f.bridge.onPluginMessage(forged)
        assertFalse(forged.result.isAllowed)
        assertFalse(f.bridge.isAuthenticated(f.player))

        val valid = PluginMessageEvent(f.actualConnection, f.player, VoidAuthVelocityProxyBridge.CHANNEL, response)
        f.bridge.onPluginMessage(valid)
        assertFalse(valid.result.isAllowed)
        assertTrue(f.bridge.isAuthenticated(f.player))
        assertTrue(f.transfer().result.isAllowed)

        f.start()
        val replay = PluginMessageEvent(f.actualConnection, f.player, VoidAuthVelocityProxyBridge.CHANNEL, response)
        f.bridge.onPluginMessage(replay)
        assertFalse(f.bridge.isAuthenticated(f.player))
        assertFalse(f.transfer().result.isAllowed)
    }
}
