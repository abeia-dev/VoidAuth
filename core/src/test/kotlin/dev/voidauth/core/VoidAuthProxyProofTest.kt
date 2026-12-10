package dev.voidauth.core

import java.util.UUID
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class VoidAuthProxyProofTest {
    @Test
    fun `proof binds player connection backend and shared secret`() {
        val signer = VoidAuthProxyProof(ByteArray(32) { 1 })
        val otherKey = VoidAuthProxyProof(ByteArray(32) { 2 })
        val player = UUID.randomUUID()
        val token = UUID.randomUUID()
        val proof = signer.sign(player, token, "login")
        assertTrue(signer.verify(player, token, "login", proof))
        assertFalse(signer.verify(UUID.randomUUID(), token, "login", proof))
        assertFalse(signer.verify(player, UUID.randomUUID(), "login", proof))
        assertFalse(signer.verify(player, token, "lobby", proof))
        assertFalse(otherKey.verify(player, token, "login", proof))
        proof[0] = (proof[0].toInt() xor 1).toByte()
        assertFalse(signer.verify(player, token, "login", proof))
    }

    @Test
    fun `invalid secrets names and proof lengths are rejected`() {
        assertThrows(IllegalArgumentException::class.java) { VoidAuthProxyProof(ByteArray(31)) }
        val signer = VoidAuthProxyProof(ByteArray(32))
        val id = UUID.randomUUID()
        assertThrows(IllegalArgumentException::class.java) { signer.sign(id, id, "") }
        assertFalse(signer.verify(id, id, "login", ByteArray(31)))
        assertFalse(signer.verify(id, id, "", ByteArray(32)))
    }

    @Test
    fun `challenge cannot be reflected as backend authentication`() {
        val signer = VoidAuthProxyProof(ByteArray(32) { 7 })
        val player = UUID.randomUUID()
        val token = UUID.randomUUID()
        val challenge = signer.signChallenge(player, token, "login")
        val response = signer.sign(player, token, "login")
        assertTrue(signer.verifyChallenge(player, token, "login", challenge))
        assertTrue(signer.verify(player, token, "login", response))
        assertFalse(signer.verify(player, token, "login", challenge))
        assertFalse(signer.verifyChallenge(player, token, "login", response))
    }
}
