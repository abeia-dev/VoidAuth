package dev.voidauth.fabric;

import org.jspecify.annotations.NonNull;

import dev.voidauth.core.VoidAuthEnrollmentMapTracker;
import dev.voidauth.core.VoidAuthI18n;
import dev.voidauth.core.VoidAuthQrCode;
import dev.voidauth.core.VoidAuthRecoveryService;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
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
    /** Players holding an enrollment map; releases it as soon as the setup ends. */
    private static final VoidAuthEnrollmentMapTracker ISSUED = new VoidAuthEnrollmentMapTracker();
    /** Matches the five-minute enrollment TTL of the recovery service plus a small grace. */
    private static final int ENROLLMENT_TTL_TICKS = 20 * 310;

    private VoidAuthFabricQrMap() { }

    static int give(ServerPlayer player, String uri, VoidAuthI18n messages,
            net.minecraft.server.MinecraftServer server) {
        if (!player.getMainHandItem().isEmpty()) return -1;
        boolean[][] modules = VoidAuthQrCode.create(uri);
        ItemStack stack = MapItem.create(player.level(), 0, 0, (byte) 0, false, false);
        MapId id = stack.get(DataComponents.MAP_ID);
        if (id == null) return -1;
        MapItemSavedData data = MapItem.getSavedData(id, player.level());
        if (data == null) return -1;
        data.colors = colors(modules);
        stack.<Component>set(DataComponents.CUSTOM_NAME, Component.literal(messages.get("2fa-map-title")));
        List<Component> lore = List.<Component>of(Component.literal(messages.get("2fa-map-lore")));
        stack.<ItemLore>set(DataComponents.LORE, new ItemLore(Objects.requireNonNull(lore)));
        CustomData.update(DataComponents.CUSTOM_DATA, stack, tag -> tag.putBoolean(MARKER, true));
        player.getInventory().setSelectedItem(stack);
        player.inventoryMenu.broadcastChanges();
        data.getHoldingPlayer(player);
        player.connection.send(data.getUpdatePacket(id, player));
        ISSUED.issued(player.getUUID());
        // If the setup is never confirmed, the map must not survive the enrollment TTL.
        if (server != null) server.submit(new net.minecraft.server.TickTask(
                server.getTickCount() + ENROLLMENT_TTL_TICKS,
                () -> expire(player, messages, id, server)));
        return id.id();
    }

    static int remove(ServerPlayer player) {
        ISSUED.end(player.getUUID());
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

    /** Reports whether the player still holds a pending enrollment map. */
    static boolean isProtectedEnrollment(UUID playerId) {
        return ISSUED.isProtected(playerId);
    }

    /**
     * Cancels the player's pending enrollment and removes its QR map.
     *
     * @return the service outcome for the caller's message
     */
    static VoidAuthRecoveryService.Result cancelEnrollment(ServerPlayer player,
            VoidAuthRecoveryService recovery) {
        VoidAuthRecoveryService.Result result = VoidAuthRecoveryService.Result.NO_PENDING_SETUP;
        if (recovery != null) {
            try {
                result = recovery.cancelEnrollment(player.getUUID());
            } catch (Exception ex) {
                result = VoidAuthRecoveryService.Result.NO_PENDING_SETUP;
            }
        }
        if (result == VoidAuthRecoveryService.Result.BUSY) return result;
        int removed = remove(player);
        if (removed > 0) System.getLogger("VoidAuth").log(System.Logger.Level.INFO,
                "Removed " + removed + " authenticator QR map(s) from " + player.getGameProfile().name()
                        + " after the enrollment was cancelled.");
        return result;
    }

    /** Removes the map without conditions; used on disconnect and expiry. */
    static void discardEnrollment(ServerPlayer player, VoidAuthRecoveryService recovery) {
        int removed = remove(player);
        if (recovery != null) {
            try {
                recovery.cancelEnrollment(player.getUUID());
            } catch (Exception ignored) {
                // The pending secret is destroyed here or expires inside the service.
            }
        }
        if (removed > 0) System.getLogger("VoidAuth").log(System.Logger.Level.INFO,
                "Removed " + removed + " authenticator QR map(s) from " + player.getGameProfile().name()
                        + " because the enrollment ended without confirmation.");
    }

    /** Removes the map when the setup was never confirmed within the enrollment TTL. */
    private static void expire(ServerPlayer player, VoidAuthI18n messages, MapId mapId,
            net.minecraft.server.MinecraftServer currentServer) {
        if (currentServer == null || currentServer.getPlayerList().getPlayer(player.getUUID()) != player)
            return; // The disconnect handler already cleaned up.
        if (!ISSUED.isProtected(player.getUUID()) || !holdsMap(player, mapId)) return;
        int removed = remove(player);
        if (removed > 0) {
            player.sendSystemMessage(Component.literal(messages.get("2fa-setup-expired")));
            System.getLogger("VoidAuth").log(System.Logger.Level.INFO,
                    "Removed " + removed + " expired authenticator QR map(s) from "
                            + player.getGameProfile().name() + ".");
        }
    }

    /** Reports whether the player still holds the enrollment map with this map id. */
    private static boolean holdsMap(ServerPlayer player, MapId mapId) {
        for (int slot = 0; slot < player.getInventory().getContainerSize(); slot++) {
            ItemStack item = player.getInventory().getItem(slot);
            if (!item.is(Items.FILLED_MAP)) continue;
            MapId held = item.get(DataComponents.MAP_ID);
            if (held != null && mapId.equals(held)) return true;
        }
        return false;
    }

    private static byte @NonNull [] colors(boolean[][] modules) {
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
