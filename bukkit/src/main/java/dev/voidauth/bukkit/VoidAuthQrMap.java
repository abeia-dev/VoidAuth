package dev.voidauth.bukkit;

import dev.voidauth.core.VoidAuthEnrollmentMapTracker;
import dev.voidauth.core.VoidAuthMessageResolver;
import dev.voidauth.core.VoidAuthQrCode;
import dev.voidauth.core.VoidAuthRecoveryService;
import java.awt.Color;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.NamespacedKey;
import org.bukkit.entity.Player;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.meta.MapMeta;
import org.bukkit.map.MapCanvas;
import org.bukkit.map.MapRenderer;
import org.bukkit.map.MapView;
import org.bukkit.persistence.PersistentDataType;
import org.bukkit.plugin.java.JavaPlugin;
import org.jspecify.annotations.NonNull;

/** Private authenticator QR maps issued during enrollment and removed after confirmation. */
final class VoidAuthQrMap {
    /** Players holding an enrollment map; protects it until the setup ends one way or another. */
    private static final VoidAuthEnrollmentMapTracker ISSUED = new VoidAuthEnrollmentMapTracker();
    /** Matches the five-minute enrollment TTL of the recovery service plus a small grace. */
    private static final long ENROLLMENT_TTL_TICKS = 20L * 310L;

    private VoidAuthQrMap() { }

    static int give(JavaPlugin plugin, Player player, String uri, VoidAuthMessages messages) {
        if (!player.getInventory().getItemInMainHand().getType().isAir()) return -1;
        boolean[][] modules = VoidAuthQrCode.create(uri);
        MapView view = Bukkit.createMap(player.getWorld());
        view.setScale(MapView.Scale.CLOSEST);
        view.setTrackingPosition(false);
        view.setUnlimitedTracking(false);
        view.setLocked(true);
        for (MapRenderer renderer : view.getRenderers()) view.removeRenderer(renderer);
        view.addRenderer(new QrRenderer(player.getUniqueId(), modules));

        ItemStack map = new ItemStack(Material.FILLED_MAP);
        MapMeta meta = (MapMeta) map.getItemMeta();
        meta.setMapView(view);
        if (VoidAuthChat.platformAudiencesAvailable()) {
            // Spigot/CraftBukkit: Adventure item-meta methods do not exist there.
            var legacy = net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer.legacySection();
            meta.setDisplayName(legacy.serialize(messages.component("2fa-map-title")));
            meta.setLore(List.of(legacy.serialize(messages.component("2fa-map-lore"))));
        } else {
            meta.customName(messages.component("2fa-map-title"));
            meta.lore(List.of(messages.component("2fa-map-lore")));
        }
        meta.getPersistentDataContainer().set(new NamespacedKey(plugin, "2fa_qr"),
                PersistentDataType.BYTE, (byte) 1);
        map.setItemMeta(meta);
        player.getInventory().setItemInMainHand(map);
        player.updateInventory();
        ISSUED.issued(player.getUniqueId());
        Bukkit.getScheduler().runTaskLater(plugin,
                () -> expire(plugin, player, messages, view.getId()), ENROLLMENT_TTL_TICKS);
        return view.getId();
    }

    static int remove(JavaPlugin plugin, Player player) {
        ISSUED.end(player.getUniqueId());
        int removed = 0;
        for (int slot = 0; slot < player.getInventory().getSize(); slot++) {
            ItemStack item = player.getInventory().getItem(slot);
            if (!isQrMap(plugin, item)) continue;
            player.getInventory().setItem(slot, null);
            removed++;
        }
        ItemStack cursor = player.getItemOnCursor();
        if (isQrMap(plugin, cursor)) {
            player.setItemOnCursor(null);
            removed++;
        }
        player.updateInventory();
        return removed;
    }

    /**
     * Reports whether the stack is a protected enrollment map held by this player.
     *
     * <p>Only the map of a setup that is still pending is protected; once the setup was
     * cancelled, confirmed or expired, the same map may be dropped like any other item.</p>
     */
    static boolean isProtectedEnrollment(JavaPlugin plugin, UUID playerId, ItemStack item) {
        return ISSUED.isProtected(playerId) && isQrMap(plugin, item);
    }

    /**
     * Cancels the player's pending enrollment and removes its QR map.
     *
     * <p>The service answers first, so a confirmation that is running concurrently keeps
     * the map; otherwise the map is removed from the whole inventory, including the
     * cursor, and nothing is registered. Stacks that are not VoidAuth QR maps are never
     * touched.</p>
     *
     * @return the service outcome for the caller's message
     */
    static VoidAuthRecoveryService.Result cancelEnrollment(JavaPlugin plugin, Player player,
            VoidAuthRecoveryService recovery) {
        return cancelEnrollment(plugin, player, recovery, VoidAuthMessageResolver.englishOnly());
    }

    /** @param console resolves the translated console line; fail-safe, never null */
    static VoidAuthRecoveryService.Result cancelEnrollment(JavaPlugin plugin, Player player,
            VoidAuthRecoveryService recovery, VoidAuthMessageResolver console) {
        VoidAuthRecoveryService.Result result = VoidAuthRecoveryService.Result.NO_PENDING_SETUP;
        if (recovery != null) {
            try {
                result = recovery.cancelEnrollment(player.getUniqueId());
            } catch (Exception ex) {
                result = VoidAuthRecoveryService.Result.NO_PENDING_SETUP;
            }
        }
        if (result == VoidAuthRecoveryService.Result.BUSY) return result;
        int removed = remove(plugin, player);
        if (removed > 0) plugin.getLogger().info(console.resolve("console.qrmap.removed-cancelled",
                Map.<String, String>of("count", Integer.toString(removed), "player", player.getName()),
                "Removed {count} authenticator QR map(s) from {player} after the enrollment was cancelled."));
        return result;
    }

    /**
     * Removes the enrollment map without conditions and cancels the pending core setup.
     *
     * <p>Used when the setup can no longer complete: the player disconnected or the
     * enrollment expired. A confirmation that is still running is never interrupted; its
     * own outcome decides whether the map stays.</p>
     */
    static void discardEnrollment(JavaPlugin plugin, Player player, VoidAuthRecoveryService recovery) {
        discardEnrollment(plugin, player, recovery, VoidAuthMessageResolver.englishOnly());
    }

    /** @param console resolves the translated console line; fail-safe, never null */
    static void discardEnrollment(JavaPlugin plugin, Player player, VoidAuthRecoveryService recovery,
            VoidAuthMessageResolver console) {
        int removed = remove(plugin, player);
        if (recovery != null) {
            try {
                recovery.cancelEnrollment(player.getUniqueId());
            } catch (Exception ignored) {
                // The pending secret is destroyed here or expires inside the service.
            }
        }
        if (removed > 0) plugin.getLogger().info(console.resolve("console.qrmap.removed-ended",
                Map.<String, String>of("count", Integer.toString(removed), "player", player.getName()),
                "Removed {count} authenticator QR map(s) from {player} because the enrollment ended without"
                        + " confirmation."));
    }

    /** Reports whether the stack is an authenticator QR map issued by this plugin. */
    static boolean isQrMap(JavaPlugin plugin, ItemStack item) {
        if (item == null) return false;
        if (!(item.getItemMeta() instanceof MapMeta meta)) return false;
        return meta.getPersistentDataContainer().has(marker(plugin), Objects.requireNonNull(PersistentDataType.BYTE));
    }

    /**
     * Removes every authenticator QR map from a collection of item stacks.
     *
     * <p>Stacks that are not marked as an authenticator QR map are left untouched.</p>
     *
     * @return the number of removed maps
     */
    static int removeFrom(JavaPlugin plugin, java.util.Collection<ItemStack> items) {
        if (items == null || items.isEmpty()) return 0;
        int removed = 0;
        for (java.util.Iterator<ItemStack> iterator = items.iterator(); iterator.hasNext();) {
            if (!isQrMap(plugin, iterator.next())) continue;
            iterator.remove();
            removed++;
        }
        return removed;
    }

    /**
     * Removes the map when the setup was never confirmed within the enrollment TTL.
     *
     * <p>The map id ties the task to one issuance, so a later enrollment keeps its own
     * map even when an older task is still scheduled.</p>
     */
    private static void expire(JavaPlugin plugin, Player player, VoidAuthMessages messages, int mapId) {
        if (!player.isOnline() || !ISSUED.isProtected(player.getUniqueId())) return;
        if (!holdsMap(plugin, player, mapId)) return;
        discardEnrollment(plugin, player, null);
        player.sendMessage(messages.get("2fa-setup-expired"));
    }

    /** Reports whether the player still holds the enrollment map with this map id. */
    private static boolean holdsMap(JavaPlugin plugin, Player player, int mapId) {
        for (int slot = 0; slot < player.getInventory().getSize(); slot++) {
            ItemStack item = player.getInventory().getItem(slot);
            if (!isQrMap(plugin, item)) continue;
            MapMeta meta = (MapMeta) item.getItemMeta();
            MapView view = meta.getMapView();
            if (view != null && view.getId() == mapId) return true;
        }
        return false;
    }

    private static @NonNull NamespacedKey marker(JavaPlugin plugin) {
        return new NamespacedKey(plugin, "2fa_qr");
    }

    private static final class QrRenderer extends MapRenderer {
        private final UUID owner;
        private final boolean[][] modules;
        private boolean rendered;

        private QrRenderer(UUID owner, boolean[][] modules) {
            super(true);
            this.owner = owner;
            this.modules = new boolean[modules.length][];
            for (int i = 0; i < modules.length; i++) this.modules[i] = modules[i].clone();
        }

        @Override public void render(MapView view, MapCanvas canvas, Player player) {
            if (rendered || !owner.equals(player.getUniqueId())) return;
            rendered = true;
            for (int y = 0; y < 128; y++)
                for (int x = 0; x < 128; x++) canvas.setPixelColor(x, y, Color.WHITE);
            int scale = Math.max(1, 128 / (modules.length + 8));
            int offset = (128 - modules.length * scale) / 2;
            for (int y = 0; y < modules.length; y++) {
                for (int x = 0; x < modules[y].length; x++) {
                    if (!modules[y][x]) continue;
                    for (int dy = 0; dy < scale; dy++)
                        for (int dx = 0; dx < scale; dx++)
                            canvas.setPixelColor(offset + x * scale + dx, offset + y * scale + dy, Color.BLACK);
                }
            }
        }
    }
}
