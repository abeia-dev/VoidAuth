package dev.voidauth.core

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Authenticates a backend's notification for one player and one proxy connection.
 *
 * The adapter must still check the actual server connection and must not relay this protocol
 * from clients. A per-connection token prevents a captured proof from authorizing a reconnect.
 */
class VoidAuthProxyProof(secret: ByteArray) {
    private val key: SecretKeySpec

    init {
        require(secret.size >= 32) { "Proxy authentication secret must contain at least 32 bytes" }
        key = SecretKeySpec(secret.copyOf(), "HmacSHA256")
    }

    /** Signs a backend response, binding its purpose and all connection fields. */
    fun sign(player: UUID, token: UUID, backend: String): ByteArray =
        signFor(RESPONSE, player, token, backend)

    /** Signs a proxy challenge; its authenticator cannot be replayed as a response. */
    fun signChallenge(player: UUID, token: UUID, backend: String): ByteArray =
        signFor(CHALLENGE, player, token, backend)

    private fun signFor(purpose: Byte, player: UUID, token: UUID, backend: String): ByteArray {
        val name = backend.toByteArray(StandardCharsets.UTF_8)
        require(name.isNotEmpty() && name.size <= 255) { "Invalid backend name" }
        val message = ByteBuffer.allocate(DOMAIN.size + 1 + 16 + 16 + 2 + name.size)
            .put(DOMAIN)
            .put(purpose)
            .putLong(player.mostSignificantBits).putLong(player.leastSignificantBits)
            .putLong(token.mostSignificantBits).putLong(token.leastSignificantBits)
            .putShort(name.size.toShort()).put(name).array()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(key)
        return mac.doFinal(message)
    }

    /** Rejects malformed proofs and compares authenticators in constant time. */
    fun verify(player: UUID, token: UUID, backend: String, proof: ByteArray): Boolean =
        verifyFor(RESPONSE, player, token, backend, proof)

    fun verifyChallenge(player: UUID, token: UUID, backend: String, proof: ByteArray): Boolean =
        verifyFor(CHALLENGE, player, token, backend, proof)

    private fun verifyFor(purpose: Byte, player: UUID, token: UUID, backend: String, proof: ByteArray): Boolean {
        if (proof.size != 32) return false
        return try {
            MessageDigest.isEqual(signFor(purpose, player, token, backend), proof)
        } catch (ex: IllegalArgumentException) {
            false
        } catch (ex: GeneralSecurityException) {
            false
        }
    }

    private companion object {
        const val CHALLENGE: Byte = 1
        const val RESPONSE: Byte = 2
        val DOMAIN = "VoidAuth/proxy-auth/v1\u0000".toByteArray(StandardCharsets.US_ASCII)
    }
}
