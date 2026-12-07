package dev.voidauth.fabric;

import dev.voidauth.core.VoidAuthI18n;
import dev.voidauth.core.VoidAuthPendingCodeGuard;
import dev.voidauth.core.VoidAuthRecoveryService;
import java.util.Objects;
import java.util.function.Supplier;
import net.fabricmc.fabric.api.message.v1.ServerMessageEvents;
import net.minecraft.network.chat.Component;
import net.minecraft.server.level.ServerPlayer;

/**
 * Blocks chat that could leak the TOTP code of a pending 2FA enrollment.
 *
 * <p>While {@code /2fa setup} is waiting for {@code /2fa confirm <code>}, any message containing a
 * six-digit run is not broadcast and the sender alone receives the hint to use the command instead.
 * The restriction is read live from {@link VoidAuthRecoveryService#hasPendingEnrollment}, so it ends
 * by itself when the enrollment is confirmed, cancelled or expires, and players without a pending
 * enrollment chat normally.</p>
 */
public final class VoidAuthFabricChatGuard {
    private VoidAuthFabricChatGuard() { }

    /**
     * Hooks {@link ServerMessageEvents#ALLOW_CHAT_MESSAGE}; suppliers are read per message because
     * the recovery service and the language bundle are (re)loaded when the server starts.
     */
    public static void register(Supplier<VoidAuthRecoveryService> recovery,
            Supplier<VoidAuthI18n> messages) {
        Objects.requireNonNull(recovery, "recovery");
        Objects.requireNonNull(messages, "messages");
        ServerMessageEvents.ALLOW_CHAT_MESSAGE.register((message, sender, boundChatType) ->
                allow(recovery.get(), messages.get(), sender, message.signedContent()));
    }

    /** @return {@code false} when the message must not be broadcast */
    private static boolean allow(VoidAuthRecoveryService recovery, VoidAuthI18n messages,
            ServerPlayer sender, String content) {
        if (recovery == null || messages == null) return true;
        if (!VoidAuthPendingCodeGuard.shouldBlockChat(recovery, sender.getUUID(), content)) return true;
        sender.sendSystemMessage(Component.literal(messages.get("2fa-chat-code-blocked")));
        return false;
    }
}
