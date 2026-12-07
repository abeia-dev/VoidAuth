package dev.voidauth.fabric;

import dev.voidauth.core.VoidAuthI18n;
import dev.voidauth.core.VoidAuthPendingCodeGuard;
import dev.voidauth.core.VoidAuthRecoveryService;
import java.util.Objects;
import java.util.function.Supplier;
import net.fabricmc.fabric.api.message.v1.ServerMessageEvents;
import net.minecraft.network.chat.Component;
import net.minecraft.server.level.ServerPlayer;

/** Stops public chat while a player's 2FA enrollment is pending. */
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
                allow(recovery.get(), messages.get(), sender));
    }

    /** @return {@code false} when the message must not be broadcast */
    private static boolean allow(VoidAuthRecoveryService recovery, VoidAuthI18n messages,
            ServerPlayer sender) {
        if (!VoidAuthPendingCodeGuard.shouldBlockChat(recovery, sender.getUUID())) return true;
        if (messages != null) sender.sendSystemMessage(Component.literal(messages.get("2fa-chat-blocked")));
        return false;
    }
}
