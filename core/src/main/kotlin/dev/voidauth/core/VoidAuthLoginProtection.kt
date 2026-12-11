package dev.voidauth.core

import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/** Short post-authentication damage immunity; never persists a player's invulnerable flag. */
class VoidAuthLoginProtection {
    private val deadlines = ConcurrentHashMap<UUID, Long>()

    fun start(player: UUID, seconds: Int) {
        if (seconds == 0) clear(player)
        else deadlines[player] = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds.toLong())
    }

    fun isProtected(player: UUID): Boolean {
        val deadline = deadlines[player] ?: return false
        if (deadline - System.nanoTime() > 0) return true
        deadlines.remove(player, deadline)
        return false
    }

    fun clear(player: UUID) {
        deadlines.remove(player)
    }
}
