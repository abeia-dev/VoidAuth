package dev.voidauth.core;

import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Tracks the players that currently hold a private enrollment map.
 *
 * <p>Adapters hand out one QR map per enrollment and ask this tracker whether the holder
 * still has a setup in progress: while it does, the map stays protected from dropping;
 * once the setup ends, the same call releases the protection so the map can never end up
 * stuck. The tracker stores only player ids, never items, and never decides what may be
 * removed — adapters identify their own maps before consulting it.</p>
 */
public final class VoidAuthEnrollmentMapTracker {
    private final Set<UUID> holders = ConcurrentHashMap.newKeySet();

    /** Records that a private enrollment map was handed to the player. */
    public void issued(UUID uuid) {
        if (uuid != null) holders.add(uuid);
    }

    /** Reports whether the player currently holds a pending enrollment map. */
    public boolean isProtected(UUID uuid) {
        return uuid != null && holders.contains(uuid);
    }

    /**
     * Releases the player's enrollment map protection.
     *
     * @return {@code true} when a pending enrollment map was held
     */
    public boolean end(UUID uuid) {
        return uuid != null && holders.remove(uuid);
    }
}
