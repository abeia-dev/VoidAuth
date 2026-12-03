/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.fabric;

import dev.voidauth.core.VoidAuthI18n;
import dev.voidauth.core.VoidAuthQrCode;
import java.util.Arrays;
import java.util.List;
import net.minecraft.core.component.DataComponents;
import net.minecraft.network.chat.Component;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.item.Items;
import net.minecraft.world.item.MapItem;
import net.minecraft.world.item.component.CustomData;
import net.minecraft.world.item.component.ItemLore;
import net.minecraft.world.level.saveddata.maps.MapId;
import net.minecraft.world.level.saveddata.maps.MapItemSavedData;

/** Vanilla QR map issued into an empty main hand during authenticator enrollment. */
final class VoidAuthFabricQrMap {
    private static final byte WHITE = 32;
    private static final byte BLACK = (byte) 207;
    private static final String MARKER = "voidauth_2fa";

    private VoidAuthFabricQrMap() { }

    static int give(ServerPlayer player, String uri, VoidAuthI18n messages) {
        if (!player.getMainHandItem().isEmpty()) return -1;
        boolean[][] modules = VoidAuthQrCode.create(uri);
        ItemStack stack = MapItem.create(player.level(), 0, 0, (byte) 0, false, false);
        MapId id = stack.get(DataComponents.MAP_ID);
        MapItemSavedData data = MapItem.getSavedData(id, player.level());
        data.colors = colors(modules);
        stack.set(DataComponents.CUSTOM_NAME, Component.literal(messages.get("2fa-map-title")));
        stack.set(DataComponents.LORE, new ItemLore(List.of(
                Component.literal(messages.get("2fa-map-lore")))));
        CustomData.update(DataComponents.CUSTOM_DATA, stack, tag -> tag.putBoolean(MARKER, true));
        player.getInventory().setSelectedItem(stack);
        player.inventoryMenu.broadcastChanges();
        data.getHoldingPlayer(player);
        player.connection.send(data.getUpdatePacket(id, player));
        return id.id();
    }

    static int remove(ServerPlayer player) {
        int removed = 0;
        for (int slot = 0; slot < player.getInventory().getContainerSize(); slot++) {
            ItemStack item = player.getInventory().getItem(slot);
            if (!item.is(Items.FILLED_MAP)) continue;
            CustomData custom = item.get(DataComponents.CUSTOM_DATA);
            if (custom == null || !custom.copyTag().getBoolean(MARKER).orElse(false)) continue;
            player.getInventory().setItem(slot, ItemStack.EMPTY);
            removed++;
        }
        if (removed > 0) player.inventoryMenu.broadcastChanges();
        return removed;
    }

    private static byte[] colors(boolean[][] modules) {
        byte[] colors = new byte[128 * 128];
        Arrays.fill(colors, WHITE);
        int scale = Math.max(1, 128 / (modules.length + 8));
        int offset = (128 - modules.length * scale) / 2;
        for (int y = 0; y < modules.length; y++) {
            for (int x = 0; x < modules[y].length; x++) {
                if (!modules[y][x]) continue;
                for (int dy = 0; dy < scale; dy++)
                    for (int dx = 0; dx < scale; dx++)
                        colors[(offset + y * scale + dy) * 128 + offset + x * scale + dx] = BLACK;
            }
        }
        return colors;
    }
}
