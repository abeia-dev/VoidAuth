package dev.voidauth.bukkit;

import org.bukkit.entity.Player;

/** Releases a pending player from the waiting area back to their saved gameplay position. */
interface VoidAuthWaitingWorldHandle {
    boolean release(Player player);
}
