package dev.voidauth.core

import org.jspecify.annotations.NullMarked

/**
 * The detailed help of the administrative `/voidauth` command.
 *
 * The old one-line usage (`/voidauth <status|reload|debug|update [...]> | admin info <uuid> | ...`)
 * only listed the names, so an administrator had to guess what each command did and which
 * arguments it expected. Every command now gets its own line with a short description, and the
 * same list is used by `/voidauth help`.
 *
 * The lines are translated through the configured language; the command names themselves stay
 * literal because they are typed verbatim.
 */
@NullMarked
class VoidAuthCommandHelp(private val console: VoidAuthMessageResolver) {

    /** Paper: the complete administrative family. */
    fun paper(): List<String> = build(PAPER)

    /** Fabric: the commands the mod registers. */
    fun fabric(): List<String> = build(FABRIC)

    /** Velocity: the commands the proxy registers. */
    fun velocity(): List<String> = build(VELOCITY)

    /**
     * Paper: the commands every player may use, each with how to call it. Shown by a bare
     * {@code /voidauth} or {@code /voidauth help} to a sender without administration rights, so
     * the answer lists what is actually usable instead of a bare permission denial.
     */
    fun player(): List<String> {
        val lines = mutableListOf<String>()
        lines += console.resolve("player.help.header",
                "%server_name%: commands you can use:")
        PLAYER_USAGE.forEach { lines += console.resolve(it, it) }
        lines += console.resolve("player.help.admin",
                "%server_name%: administrative commands need the voidauth.admin permission.")
        return lines
    }

    private fun build(keys: List<String>): List<String> {
        val lines = mutableListOf<String>()
        lines += console.resolve("console.help.header", "VoidAuth administration:")
        keys.forEach { lines += console.resolve(it, it) }
        lines += console.resolve("console.help.footer", "Run /voidauth <command> to use one of them.")
        return lines
    }

    companion object {
        private val PAPER = listOf(
            "console.help.status",
            "console.help.reload",
            "console.help.debug",
            "console.help.update",
            "console.help.admin-info",
            "console.help.admin-list",
            "console.help.verify",
            "console.help.forcelogin",
            "console.help.delete",
            "console.help.unregister",
            "console.help.dupeip",
            "console.help.register",
            "console.help.changepass",
            "console.help.export",
            "console.help.import")

        private val FABRIC = listOf(
            "console.help.status",
            "console.help.update",
            "console.help.export",
            "console.help.import")

        private val VELOCITY = listOf(
            "console.velocity.help.status",
            "console.velocity.help.reload",
            "console.help.update")

        /** Player-facing commands, in the order they are listed by {@link #player()}. */
        private val PLAYER_USAGE = listOf(
            "usage-login",
            "usage-register",
            "usage-changepass",
            "usage-unregister",
            "usage-2fa",
            "usage-recovery",
            "usage-logout",
            "usage-premium",
            "usage-elyby",
            "usage-forcelogin")
    }
}
