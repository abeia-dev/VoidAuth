package dev.voidauth.velocity

import com.velocitypowered.api.command.CommandSource
import com.velocitypowered.api.command.SimpleCommand
import com.velocitypowered.api.proxy.ConsoleCommandSource
import com.velocitypowered.api.proxy.Player
import com.velocitypowered.api.proxy.ProxyServer
import com.velocitypowered.api.proxy.config.ProxyConfig
import java.lang.reflect.Proxy
import java.nio.file.Path
import net.kyori.adventure.text.TextComponent
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.slf4j.LoggerFactory

class VoidAuthVelocityCommandTest {
    @TempDir
    lateinit var directory: Path

    private inline fun <reified T> stub(noinline call: (String, Array<out Any?>) -> Any?): T {
        val instance = Proxy.newProxyInstance(T::class.java.classLoader, arrayOf(T::class.java)) { self, method, args ->
            when (method.name) {
                "equals" -> self === args?.get(0)
                "hashCode" -> System.identityHashCode(self)
                "toString" -> "stub:${T::class.java.simpleName}"
                else -> call(method.name, args ?: emptyArray())
            }
        }
        return T::class.java.cast(instance)
    }

    @Test
    fun `console receives useful help status and usage while unconfirmed admins are refused`() {
        val lines = mutableListOf<String>()
        val console: ConsoleCommandSource = stub { method, args ->
            if (method == "sendMessage") {
                args.filterIsInstance<TextComponent>().forEach { lines += it.content() }
            }
            null
        }
        val config: ProxyConfig = stub { method, _ -> if (method == "isOnlineMode") true else null }
        val proxy: ProxyServer = stub { method, _ ->
            when (method) {
                "getConsoleCommandSource" -> console
                "getConfiguration" -> config
                "getPlayerCount" -> 2
                else -> null
            }
        }
        val plugin = VoidAuthVelocityPlugin(proxy, LoggerFactory.getLogger("command-test"), directory)
        val commandType = Class.forName("dev.voidauth.velocity.VoidAuthVelocityPlugin\$VoidAuthCommand")
        val constructor = commandType.getDeclaredConstructor(VoidAuthVelocityPlugin::class.java)
        constructor.isAccessible = true
        val command = constructor.newInstance(plugin) as SimpleCommand

        fun invocation(source: CommandSource, vararg args: String): SimpleCommand.Invocation =
            stub { method, _ ->
                when (method) {
                    "source" -> source
                    "arguments" -> args
                    "alias" -> "voidauth"
                    else -> null
                }
            }

        val help = invocation(console, "help")
        assertTrue(command.hasPermission(help))
        command.execute(help)
        assertTrue(lines.any { it.contains("/voidauth status") })
        assertTrue(lines.any { it.contains("/voidauth reload") })
        assertTrue(lines.any { it.contains("/voidauth update") })
        lines.clear()
        command.execute(invocation(console, "status"))
        assertTrue(lines.any { it.contains("identity: Mojang mixed") })
        command.execute(invocation(console, "status", "extra"))
        assertTrue(lines.any { it.contains("/voidauth status") && it.contains("Usage") })
        assertTrue(command.suggest(invocation(console)).containsAll(listOf("status", "reload", "update", "help")))
        // The console always reaches execute(): import/export answer with the backend-only
        // explanation instead of being forwarded (players still forward to the backend).
        assertTrue(command.hasPermission(invocation(console, "import", "nlogin", "accounts.db")))
        lines.clear()
        command.execute(invocation(console, "import", "nlogin", "accounts.db"))
        assertTrue(lines.any { it.contains("/voidauth import") })

        val admin: Player = stub { method, _ -> if (method == "hasPermission") true else null }
        assertFalse(command.hasPermission(invocation(admin, "status")))
    }
}
