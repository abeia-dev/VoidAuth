package dev.voidauth.bukkit;

import java.lang.reflect.Method;
import java.util.function.Predicate;
import java.util.function.Supplier;
import net.kyori.adventure.text.Component;
import org.bukkit.entity.Player;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Picks the waiting-area implementation for the running server: the Paper one
 * (spawn chosen during the configuration phase) where that event exists, the
 * Spigot one (teleport on join) elsewhere. The Paper class is loaded reflectively
 * so this factory — and the plugin — still load where it is absent (Spigot jar).
 */
final class VoidAuthWaitingWorlds {

    private VoidAuthWaitingWorlds() {
    }

    static VoidAuthWaitingWorldHandle create(JavaPlugin plugin, boolean isolateNewJoins,
            Predicate<Player> pending, Supplier<Component> failureMessage) {
        java.nio.file.Path positions = plugin.getDataFolder().toPath().resolve("waiting-positions");
        if (!isolateNewJoins && !java.nio.file.Files.exists(positions)) return null;
        if (hasClass("io.papermc.paper.event.player.AsyncPlayerSpawnLocationEvent")) {
            try {
                Class<?> paper = Class.forName("dev.voidauth.bukkit.VoidAuthPaperWaitingWorld");
                Method start = paper.getMethod("start", JavaPlugin.class, boolean.class,
                        Predicate.class, Supplier.class);
                return (VoidAuthWaitingWorldHandle) start.invoke(null, plugin, isolateNewJoins, pending, failureMessage);
            } catch (ReflectiveOperationException ex) {
                plugin.getLogger().warning("VoidAuth could not start the Paper waiting world (" + ex + "); "
                        + "pending players stay at their login position.");
                return null;
            }
        }
        return new VoidAuthSpigotWaitingWorld(plugin, isolateNewJoins, pending, failureMessage);
    }

    private static boolean hasClass(String name) {
        try {
            Class.forName(name);
            return true;
        } catch (ClassNotFoundException ex) {
            return false;
        }
    }
}
