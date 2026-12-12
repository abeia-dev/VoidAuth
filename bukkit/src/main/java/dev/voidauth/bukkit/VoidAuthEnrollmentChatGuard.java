package dev.voidauth.bukkit;

import dev.voidauth.core.VoidAuthPendingCodeGuard;
import dev.voidauth.core.VoidAuthRecoveryService;
import java.util.Objects;
import java.util.function.Supplier;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.AsyncPlayerChatEvent;

/** Stops public chat while a player's 2FA enrollment is pending. */
final class VoidAuthEnrollmentChatGuard implements Listener {
    private final Supplier<VoidAuthRecoveryService> recovery;
    private final Supplier<VoidAuthMessages> messages;

    VoidAuthEnrollmentChatGuard(Supplier<VoidAuthRecoveryService> recovery,
            Supplier<VoidAuthMessages> messages) {
        this.recovery = Objects.requireNonNull(recovery, "recovery");
        this.messages = Objects.requireNonNull(messages, "messages");
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onChat(AsyncPlayerChatEvent event) {
        Player player = event.getPlayer();
        if (!VoidAuthPendingCodeGuard.shouldBlockChat(recovery.get(), player.getUniqueId())) return;
        event.setCancelled(true);
        VoidAuthMessages snapshot = messages.get();
        if (snapshot != null) player.sendMessage(snapshot.get("2fa-chat-blocked"));
    }
}
