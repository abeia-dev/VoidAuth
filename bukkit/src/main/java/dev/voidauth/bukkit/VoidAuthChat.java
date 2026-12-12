package dev.voidauth.bukkit;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import net.kyori.adventure.audience.Audience;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.title.Title;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;

/**
 * Sends Adventure content to players/senders on every supported server.
 * On Paper (and forks) Bukkit senders already are Adventure audiences, so calls
 * go directly. On Spigot/CraftBukkit (the relocated adventure-platform-bukkit
 * copy bundled in the Spigot jar) the platform audiences are used reflectively,
 * which keeps this class loadable on Paper where that library is absent.
 */
final class VoidAuthChat {

    private static final Method PLATFORM_PLAYER;
    private static final Method PLATFORM_SENDER;

    static {
        Method player = null;
        Method sender = null;
        try {
            Class<?> audiences = Class.forName("dev.voidauth.libs.adventure.platform.bukkit.BukkitAudiences");
            player = audiences.getMethod("player", Player.class);
            sender = audiences.getMethod("sender", CommandSender.class);
        } catch (ClassNotFoundException | NoSuchMethodException ex) {
            player = null;
            sender = null;
        }
        PLATFORM_PLAYER = player;
        PLATFORM_SENDER = sender;
    }

    static boolean platformAudiencesAvailable() {
        return PLATFORM_PLAYER != null;
    }

    static void send(Player player, Component component) {
        audience(player).sendMessage(component);
    }

    static void send(CommandSender sender, Component component) {
        audience(sender).sendMessage(component);
    }

    static void title(Player player, Title title) {
        audience(player).showTitle(title);
    }

    private static Audience audience(Player player) {
        if (PLATFORM_PLAYER != null) {
            try {
                return (Audience) PLATFORM_PLAYER.invoke(null, player);
            } catch (IllegalAccessException | InvocationTargetException ex) {
                throw new IllegalStateException("Could not obtain a platform audience for a player", ex);
            }
        }
        return player;
    }

    private static Audience audience(CommandSender sender) {
        if (sender instanceof Player player) {
            return audience(player);
        }
        if (PLATFORM_SENDER != null) {
            try {
                return (Audience) PLATFORM_SENDER.invoke(null, sender);
            } catch (IllegalAccessException | InvocationTargetException ex) {
                throw new IllegalStateException("Could not obtain a platform audience for a sender", ex);
            }
        }
        return (Audience) sender;
    }
}
