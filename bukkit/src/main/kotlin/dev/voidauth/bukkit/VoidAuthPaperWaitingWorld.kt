package dev.voidauth.bukkit

import io.papermc.paper.event.player.AsyncPlayerSpawnLocationEvent
import io.papermc.paper.math.Position
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.Random
import java.util.UUID
import java.util.function.Predicate
import java.util.function.Supplier
import net.kyori.adventure.text.Component
import org.bukkit.Bukkit
import org.bukkit.Difficulty
import org.bukkit.Location
import org.bukkit.NamespacedKey
import org.bukkit.WorldCreator
import org.bukkit.entity.Player
import org.bukkit.event.EventHandler
import org.bukkit.event.EventPriority
import org.bukkit.event.Listener
import org.bukkit.event.player.PlayerTeleportEvent
import org.bukkit.generator.ChunkGenerator
import org.bukkit.generator.WorldInfo
import org.bukkit.plugin.java.JavaPlugin

/** Selects the waiting spawn during configuration, before the client can receive gameplay coordinates. */
class VoidAuthPaperWaitingWorld private constructor(
    private val plugin: JavaPlugin,
    private val isolateNewJoins: Boolean,
    private val waitingSpawn: Location,
    private val gameplaySpawn: Location,
    private val positions: Path,
    private val pending: Predicate<Player>,
    private val failureMessage: Supplier<Component>
) : Listener, VoidAuthWaitingWorldHandle {
    @EventHandler(priority = EventPriority.HIGHEST)
    fun selectSpawn(event: AsyncPlayerSpawnLocationEvent) {
        val original = event.spawnLocation.clone()
        if (!isolateNewJoins || original.world?.key == KEY) return
        event.spawnLocation = waitingSpawn.clone()
        try {
            val player = event.connection.profile.id ?: throw IOException("Player profile has no UUID")
            save(player, original)
        } catch (ex: IOException) {
            plugin.logger.warning("VoidAuth could not save the gameplay position before login: ${ex.message}")
            event.connection.disconnect(failureMessage.get())
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    fun preventLeaving(event: PlayerTeleportEvent) {
        if (event.from.world?.key == KEY && event.to?.world?.key != KEY && pending.test(event.player)) {
            event.isCancelled = true
        }
    }

    /** Only called when a verified session is about to enter gameplay. */
    override fun release(player: Player): Boolean {
        if (player.world.key != KEY) return true
        val destination = try {
            read(player.uniqueId) ?: gameplaySpawn.clone()
        } catch (ex: IOException) {
            plugin.logger.warning("VoidAuth could not restore the gameplay position after login: ${ex.message}")
            return false
        }
        return player.teleport(destination, PlayerTeleportEvent.TeleportCause.PLUGIN)
    }

    private fun path(player: UUID): Path = positions.resolve("$player.dat")

    private fun save(player: UUID, location: Location) {
        val temporary = Files.createTempFile(positions, "$player-", ".tmp")
        try {
            DataOutputStream(Files.newOutputStream(temporary)).use { out ->
                val world = location.world?.uid ?: throw IOException("Gameplay position has no world")
                out.writeLong(world.mostSignificantBits)
                out.writeLong(world.leastSignificantBits)
                out.writeDouble(location.x)
                out.writeDouble(location.y)
                out.writeDouble(location.z)
                out.writeFloat(location.yaw)
                out.writeFloat(location.pitch)
            }
            try {
                Files.move(temporary, path(player), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(temporary, path(player), StandardCopyOption.REPLACE_EXISTING)
            }
        } finally {
            Files.deleteIfExists(temporary)
        }
    }

    private fun read(player: UUID): Location? {
        val file = path(player)
        if (Files.notExists(file)) return null
        return DataInputStream(Files.newInputStream(file)).use { input ->
            val world = Bukkit.getWorld(UUID(input.readLong(), input.readLong()))
            if (world == null || world.key == KEY) return@use null
            Location(world, input.readDouble(), input.readDouble(), input.readDouble(), input.readFloat(), input.readFloat())
        }
    }

    companion object {
        private val KEY = NamespacedKey("voidauth", "waiting")
        private const val FLOOR_Y = 63
        private const val CENTER = 8.5

        @JvmStatic
        fun start(
            plugin: JavaPlugin,
            isolateNewJoins: Boolean,
            pending: Predicate<Player>,
            failureMessage: Supplier<Component>
        ): VoidAuthPaperWaitingWorld? {
            val positions = plugin.dataFolder.toPath().resolve("waiting-positions")
            if (!isolateNewJoins && Files.notExists(positions)) return null
            Files.createDirectories(positions)
            val main = Bukkit.getWorlds().first { it.key != KEY }
            check(Bukkit.getWorld(KEY) == null) { "The reserved world voidauth:waiting is already in use" }
            val world = checkNotNull(WorldCreator.ofKey(KEY)
                .generateStructures(false)
                .generator(WaitingGenerator())
                .forcedSpawnPosition(Position.fine(CENTER, FLOOR_Y + 1.0, CENTER), 0f, 0f)
                .createWorld()) { "Cannot load the VoidAuth waiting world" }
            world.difficulty = Difficulty.PEACEFUL
            val waiting = Location(world, CENTER, FLOOR_Y + 1.0, CENTER)
            return VoidAuthPaperWaitingWorld(plugin, isolateNewJoins, waiting, main.spawnLocation, positions,
                pending, failureMessage).also { Bukkit.getPluginManager().registerEvents(it, plugin) }
        }
    }

    /**
     * Intentionally generates nothing: the waiting world is an empty void. Pending players
     * cannot move (the plugin cancels position changes), so they hover at the spawn point.
     * The plugin grants flight while pending, so hovering does not trip the vanilla fly check.
     */
    private class WaitingGenerator : ChunkGenerator() {
        override fun generateNoise(worldInfo: WorldInfo, random: Random, chunkX: Int, chunkZ: Int, data: ChunkData) {
            // No blocks anywhere.
        }
    }
}
