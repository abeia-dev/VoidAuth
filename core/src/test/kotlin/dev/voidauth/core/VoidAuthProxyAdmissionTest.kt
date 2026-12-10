package dev.voidauth.core

import java.util.UUID
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class VoidAuthProxyAdmissionTest {
    @Test
    fun `blocks lobby until current login backend authenticates`() {
        val gate = VoidAuthProxyAdmission("login")
        val proof = VoidAuthProxyProof(ByteArray(32) { 5 })
        val player = UUID.randomUUID()
        val token = gate.begin(player)
        assertTrue(gate.mayConnect(player, token, "login"))
        assertFalse(gate.mayConnect(player, token, "lobby"))
        val valid = proof.sign(player, token, "login")
        assertFalse(gate.authenticated(player, token, "lobby", valid, proof))
        assertFalse(gate.authenticated(player, UUID.randomUUID(), "login", valid, proof))
        assertFalse(gate.authenticated(player, token, "login", proof.signChallenge(player, token, "login"), proof))
        assertFalse(gate.mayConnect(player, token, "lobby"))
        assertTrue(gate.authenticated(player, token, "login", valid, proof))
        assertTrue(gate.mayConnect(player, token, "lobby"))
    }

    @Test
    fun `reconnect invalidates prior token and delayed disconnect`() {
        val gate = VoidAuthProxyAdmission("login")
        val proof = VoidAuthProxyProof(ByteArray(32) { 5 })
        val player = UUID.randomUUID()
        val old = gate.begin(player)
        val signed = proof.sign(player, old, "login")
        assertTrue(gate.authenticated(player, old, "login", signed, proof))
        val current = gate.begin(player)
        assertFalse(gate.authenticated(player, old, "login", signed, proof))
        assertFalse(gate.mayConnect(player, old, "lobby"))
        gate.disconnect(player, old)
        assertTrue(gate.mayConnect(player, current, "login"))
        assertFalse(gate.mayConnect(player, current, "lobby"))
        gate.disconnect(player, current)
        assertFalse(gate.mayConnect(player, current, "login"))
    }

    @Test
    fun `players cannot authenticate or transfer using each others token`() {
        val gate = VoidAuthProxyAdmission("login")
        val proof = VoidAuthProxyProof(ByteArray(32) { 5 })
        val first = UUID.randomUUID()
        val second = UUID.randomUUID()
        val firstToken = gate.begin(first)
        val secondToken = gate.begin(second)
        assertFalse(gate.authenticated(first, secondToken, "login", proof.sign(second, secondToken, "login"), proof))
        assertFalse(gate.mayConnect(first, secondToken, "login"))
        assertTrue(gate.authenticated(first, firstToken, "login", proof.sign(first, firstToken, "login"), proof))
        assertFalse(gate.mayConnect(second, secondToken, "lobby"))
    }
}
