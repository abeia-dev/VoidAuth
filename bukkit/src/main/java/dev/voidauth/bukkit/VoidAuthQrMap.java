/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.bukkit;

import dev.voidauth.core.VoidAuthQrCode;
import java.util.Arrays;
import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.NamespacedKey;
import org.bukkit.entity.Player;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.meta.MapMeta;
import org.bukkit.map.MapCanvas;
import org.bukkit.map.MapPalette;
import org.bukkit.map.MapRenderer;
import org.bukkit.map.MapView;
import org.bukkit.persistence.PersistentDataType;
import org.bukkit.plugin.java.JavaPlugin;

/** Private authenticator QR maps issued during enrollment and removed after confirmation. */
final class VoidAuthQrMap {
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
        view.addRenderer(new QrRenderer(modules));

        ItemStack map = new ItemStack(Material.FILLED_MAP);
        MapMeta meta = (MapMeta) map.getItemMeta();
        meta.setMapView(view);
        meta.setDisplayName(messages.get("2fa-map-title"));
        meta.setLore(java.util.List.of(messages.get("2fa-map-lore")));
        meta.getPersistentDataContainer().set(new NamespacedKey(plugin, "2fa_qr"),
                PersistentDataType.BYTE, (byte) 1);
        map.setItemMeta(meta);
        player.getInventory().setItemInMainHand(map);
        player.updateInventory();
        return view.getId();
    }

    static int remove(JavaPlugin plugin, Player player) {
        NamespacedKey marker = marker(plugin);
        int removed = 0;
        for (int slot = 0; slot < player.getInventory().getSize(); slot++) {
            ItemStack item = player.getInventory().getItem(slot);
            if (!isQrMap(plugin, item)) continue;
            player.getInventory().setItem(slot, null);
            removed++;
        }
        player.updateInventory();
        return removed;
    }

    /** Reports whether the stack is an authenticator QR map issued by this plugin. */
    static boolean isQrMap(JavaPlugin plugin, ItemStack item) {
        if (item == null) return false;
        if (!(item.getItemMeta() instanceof MapMeta meta)) return false;
        return meta.getPersistentDataContainer().has(marker(plugin), PersistentDataType.BYTE);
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

    private static NamespacedKey marker(JavaPlugin plugin) {
        return new NamespacedKey(plugin, "2fa_qr");
    }

    private static final class QrRenderer extends MapRenderer {
        private final boolean[][] modules;
        private boolean rendered;

        private QrRenderer(boolean[][] modules) {
            this.modules = Arrays.stream(modules).map(boolean[]::clone).toArray(boolean[][]::new);
        }

        @Override public void render(MapView view, MapCanvas canvas, Player player) {
            if (rendered) return;
            rendered = true;
            byte black = MapPalette.matchColor(0, 0, 0);
            for (int y = 0; y < 128; y++)
                for (int x = 0; x < 128; x++) canvas.setPixel(x, y, MapPalette.WHITE);
            int scale = Math.max(1, 128 / (modules.length + 8));
            int offset = (128 - modules.length * scale) / 2;
            for (int y = 0; y < modules.length; y++) {
                for (int x = 0; x < modules[y].length; x++) {
                    if (!modules[y][x]) continue;
                    for (int dy = 0; dy < scale; dy++)
                        for (int dx = 0; dx < scale; dx++)
                            canvas.setPixel(offset + x * scale + dx, offset + y * scale + dy, black);
                }
            }
        }
    }
}
