package dev.voidauth.velocity

import com.velocitypowered.api.event.Subscribe
import com.velocitypowered.api.event.player.ServerPreConnectEvent
import dev.voidauth.core.VoidAuthMessageResolver
import net.kyori.adventure.text.Component

/**
 * Keeps backend connections closed until bridge configuration has been validated. An explicit
 * disabled configuration opens this guard; a parse, key or bridge startup error does not.
 */
class VoidAuthVelocityBridgeGuard {
    @Volatile
    private var closed = true

    @Volatile
    private var messages = VoidAuthMessageResolver.englishOnly()

    fun open() {
        closed = false
    }

    fun updateMessages(resolver: VoidAuthMessageResolver) {
        messages = resolver
    }

    @Subscribe(priority = Short.MIN_VALUE)
    fun onServerPreConnect(event: ServerPreConnectEvent) {
        if (!closed || !event.result.isAllowed) return
        event.result = ServerPreConnectEvent.ServerResult.denied()
        val message = Component.text(messages.resolve(
            "disconnect-auth-unavailable", "%server_name%: authentication is unavailable."
        ))
        if (event.previousServer == null) event.player.disconnect(message)
        else event.player.sendMessage(message)
    }
}
