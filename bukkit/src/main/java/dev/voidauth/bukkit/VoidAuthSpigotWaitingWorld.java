package dev.voidauth.bukkit;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Random;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.function.Supplier;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;
import org.bukkit.Bukkit;
import org.bukkit.Difficulty;
import org.bukkit.Location;
import org.bukkit.World;
import org.bukkit.WorldCreator;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerTeleportEvent;
import org.bukkit.generator.ChunkGenerator;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Spigot/CraftBukkit waiting area. Without Paper's spawn-location event the
 * gameplay position is saved and the player teleported on join instead; the
 * player may briefly see the real spawn, but pending movement is frozen by the
 * plugin from the first tick. Folia never reaches this class (no Paper event,
 * and dynamic world creation is unsupported there — see VoidAuthPaperWaitingWorld
 * degradation on the Paper side; on Folia the factory still resolves here only
 * when the Paper spawn event is absent, so prefer the Paper build on Folia).
 */
final class VoidAuthSpigotWaitingWorld implements Listener, VoidAuthWaitingWorldHandle {

    private static final String WORLD_NAME = "voidauth_waiting";
    private static final double CENTER = 8.5;
    private static final int FLOOR_Y = 63;

    private final JavaPlugin plugin;
    private final boolean isolateNewJoins;
    private final Location waitingSpawn;
    private final World waitingWorld;
    private final Path positions;
    private final Predicate<Player> pending;
    private final Supplier<Component> failureMessage;

    VoidAuthSpigotWaitingWorld(JavaPlugin plugin, boolean isolateNewJoins,
            Predicate<Player> pending, Supplier<Component> failureMessage) {
        this.plugin = plugin;
        this.isolateNewJoins = isolateNewJoins;
        this.positions = plugin.getDataFolder().toPath().resolve("waiting-positions");
        this.pending = pending;
        this.failureMessage = failureMessage;
        World world = Bukkit.getWorld(WORLD_NAME);
        if (world == null) {
            try {
                world = new WorldCreator(WORLD_NAME)
                        .generateStructures(false)
                        .generator(new WaitingGenerator())
                        .createWorld();
            } catch (UnsupportedOperationException ex) {
                plugin.getLogger().warning("VoidAuth waiting world unavailable on this server "
                        + "(dynamic world creation is unsupported); pending players stay put.");
                world = null;
            }
        }
        this.waitingWorld = world;
        if (world != null) {
            world.setDifficulty(Difficulty.PEACEFUL);
        }
        this.waitingSpawn = world == null ? null : new Location(world, CENTER, FLOOR_Y + 1.0, CENTER);
        if (world != null) {
            Bukkit.getPluginManager().registerEvents(this, plugin);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onJoin(PlayerJoinEvent event) {
        if (!isolateNewJoins || waitingWorld == null) return;
        Player player = event.getPlayer();
        if (player.getWorld() == waitingWorld) return;
        try {
            save(player.getUniqueId(), player.getLocation().clone());
        } catch (IOException ex) {
            plugin.getLogger().warning("VoidAuth could not save the gameplay position before login: " + ex.getMessage());
            player.kickPlayer(LegacyComponentSerializer.legacySection().serialize(failureMessage.get()));
            return;
        }
        player.teleport(waitingSpawn.clone());
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void preventLeaving(PlayerTeleportEvent event) {
        if (waitingWorld != null && event.getFrom().getWorld() == waitingWorld
                && (event.getTo() == null || event.getTo().getWorld() != waitingWorld)
                && pending.test(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @Override public boolean release(Player player) {
        if (waitingWorld == null || player.getWorld() != waitingWorld) return true;
        Location destination;
        try {
            destination = read(player.getUniqueId());
        } catch (IOException ex) {
            plugin.getLogger().warning("VoidAuth could not restore the gameplay position after login: " + ex.getMessage());
            return false;
        }
        if (destination == null) {
            destination = waitingWorld.getSpawnLocation();
        }
        return player.teleport(destination);
    }

    private Path path(UUID player) {
        return positions.resolve(player + ".dat");
    }

    private void save(UUID player, Location location) throws IOException {
        Files.createDirectories(positions);
        Path temporary = Files.createTempFile(positions, player + "-", ".tmp");
        try {
            try (DataOutputStream out = new DataOutputStream(Files.newOutputStream(temporary))) {
                UUID world = location.getWorld() == null ? null : location.getWorld().getUID();
                if (world == null) throw new IOException("Gameplay position has no world");
                out.writeLong(world.getMostSignificantBits());
                out.writeLong(world.getLeastSignificantBits());
                out.writeDouble(location.getX());
                out.writeDouble(location.getY());
                out.writeDouble(location.getZ());
                out.writeFloat(location.getYaw());
                out.writeFloat(location.getPitch());
            }
            try {
                Files.move(temporary, path(player), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(temporary, path(player), StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private Location read(UUID player) throws IOException {
        Path file = path(player);
        if (Files.notExists(file)) return null;
        try (DataInputStream input = new DataInputStream(Files.newInputStream(file))) {
            World world = Bukkit.getWorld(new UUID(input.readLong(), input.readLong()));
            if (world == null || world == waitingWorld) return null;
            return new Location(world, input.readDouble(), input.readDouble(), input.readDouble(),
                    input.readFloat(), input.readFloat());
        }
    }

    /** Intentionally generates nothing: an empty void, like the Paper waiting world. */
    private static final class WaitingGenerator extends ChunkGenerator {
        @Override public void generateNoise(org.bukkit.generator.WorldInfo worldInfo, Random random,
                int chunkX, int chunkZ, ChunkGenerator.ChunkData data) {
            // No blocks anywhere.
        }
    }
}
