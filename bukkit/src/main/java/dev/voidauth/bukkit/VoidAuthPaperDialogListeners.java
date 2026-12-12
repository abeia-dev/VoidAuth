package dev.voidauth.bukkit;

import com.destroystokyo.paper.event.player.PlayerConnectionCloseEvent;
import io.papermc.paper.event.connection.configuration.AsyncPlayerConnectionConfigureEvent;
import io.papermc.paper.event.player.PlayerCustomClickEvent;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;

/**
 * Paper-only pre-join dialog entry points. Kept out of the main plugin class so
 * the plugin still loads on Spigot/CraftBukkit, where these event types do not
 * exist; the plugin registers these listeners only when the Dialog API is present.
 * The implementations themselves stay on the plugin (package-private delegates).
 */
final class VoidAuthPaperConfigureListener implements Listener {
    private final VoidAuthBukkitPlugin plugin;

    VoidAuthPaperConfigureListener(VoidAuthBukkitPlugin plugin) {
        this.plugin = plugin;
    }

    @EventHandler public void onConfigure(AsyncPlayerConnectionConfigureEvent event) {
        plugin.onPaperConfigure(event);
    }
}

final class VoidAuthPaperClickListener implements Listener {
    private final VoidAuthBukkitPlugin plugin;

    VoidAuthPaperClickListener(VoidAuthBukkitPlugin plugin) {
        this.plugin = plugin;
    }

    @EventHandler public void onPreJoinClick(PlayerCustomClickEvent event) {
        plugin.onPaperClick(event);
    }
}

final class VoidAuthPaperCloseListener implements Listener {
    private final VoidAuthBukkitPlugin plugin;

    VoidAuthPaperCloseListener(VoidAuthBukkitPlugin plugin) {
        this.plugin = plugin;
    }

    @EventHandler public void onConnectionClose(PlayerConnectionCloseEvent event) {
        plugin.onPaperConnectionClose(event);
    }
}
