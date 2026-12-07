package dev.voidauth.bukkit;

import dev.voidauth.core.VoidAuthPendingCodeGuard;
import dev.voidauth.core.VoidAuthRecoveryService;
import java.util.Objects;
import java.util.function.Supplier;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import io.papermc.paper.event.player.AsyncChatEvent;

/**
 * Cancels chat that could leak the TOTP code of a pending 2FA enrollment.
 *
 * <p>While {@code /2fa setup} is waiting for {@code /2fa confirm <code>}, any message containing a
 * six-digit run is dropped and the sender alone receives the hint to use the command instead; nothing
 * is broadcast. The restriction is read live from
 * {@link VoidAuthRecoveryService#hasPendingEnrollment}, so it ends by itself when the enrollment is
 * confirmed, cancelled or expires, and players without a pending enrollment chat normally.</p>
 */
final class VoidAuthEnrollmentChatGuard implements Listener {
    private final Supplier<VoidAuthRecoveryService> recovery;
    private final Supplier<VoidAuthMessages> messages;

    VoidAuthEnrollmentChatGuard(Supplier<VoidAuthRecoveryService> recovery,
            Supplier<VoidAuthMessages> messages) {
        this.recovery = Objects.requireNonNull(recovery, "recovery");
        this.messages = Objects.requireNonNull(messages, "messages");
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onChat(AsyncChatEvent event) {
        String message = PlainTextComponentSerializer.plainText().serialize(event.originalMessage());
        if (guard(event.getPlayer(), message, recovery.get(), messages.get()))
            event.setCancelled(true);
    }

    /**
     * Sends the private hint and reports whether the message must be cancelled.
     *
     * @return {@code true} when the sender has a pending enrollment and the message could contain
     *         its code
     */
    static boolean guard(Player player, String message, VoidAuthRecoveryService recovery,
            VoidAuthMessages messages) {
        if (recovery == null || messages == null) return false;
        if (!VoidAuthPendingCodeGuard.shouldBlockChat(recovery, player.getUniqueId(), message))
            return false;
        player.sendMessage(messages.get("2fa-chat-code-blocked"));
        return true;
    }
}
