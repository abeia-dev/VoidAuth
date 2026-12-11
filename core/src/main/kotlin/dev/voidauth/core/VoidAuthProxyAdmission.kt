package dev.voidauth.core

import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Per-connection transfer gate for a proxy with a dedicated authentication backend.
 *
 * The proxy adapter must obtain [backend] from its trusted server connection, never from a
 * client-supplied payload, and must deliver [begin]'s token only to that connection. A token is
 * valid for one proxy connection; disconnect and reconnect invalidate all previous tokens.
 */
class VoidAuthProxyAdmission(private val loginBackend: String) {
    init {
        require(loginBackend.isNotBlank())
    }

    private data class Session(val token: UUID, val authenticated: Boolean)

    private val sessions = ConcurrentHashMap<UUID, Session>()

    /** Replaces any previous connection state and returns its fresh correlation token. */
    fun begin(player: UUID): UUID {
        val token = UUID.randomUUID()
        sessions[player] = Session(token, false)
        return token
    }

    /**
     * Returns true on the first valid signed notification for this connection.
     * The caller must derive [backend] from the proxy's connection object, not the payload.
     */
    fun authenticated(
        player: UUID,
        token: UUID,
        backend: String,
        proof: ByteArray,
        verifier: VoidAuthProxyProof
    ): Boolean {
        if (backend != loginBackend) return false
        if (!verifier.verify(player, token, backend, proof)) return false
        var accepted = false
        sessions.computeIfPresent(player) { _, session ->
            if (session.token == token && !session.authenticated) {
                accepted = true
                session.copy(authenticated = true)
            } else {
                session
            }
        }
        return accepted
    }

    /** Allows the login backend initially; other destinations require authentication. */
    fun mayConnect(player: UUID, token: UUID, backend: String): Boolean {
        val session = sessions[player] ?: return false
        return session.token == token && (backend == loginBackend || session.authenticated)
    }

    /** Reports whether the current connection of the player was already confirmed. */
    fun isAuthenticated(player: UUID): Boolean = sessions[player]?.authenticated == true

    /** Removes only the indicated connection, not a newer connection with the same player UUID. */
    fun disconnect(player: UUID, token: UUID) {
        sessions.computeIfPresent(player) { _, session ->
            if (session.token == token) null else session
        }
    }
}
