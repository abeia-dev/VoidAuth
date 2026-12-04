/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

final class VoidAuthImpersonationTicketTest {

    private static Clock mutableClock(AtomicReference<Instant> now) {
        return new Clock() {
            @Override public ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return now.get(); }
        };
    }

    private static VoidAuthImpersonationTicket store(AtomicReference<Instant> now) {
        return new VoidAuthImpersonationTicket(mutableClock(now), Duration.ofSeconds(60));
    }

    @Test void redeemsOnceAndPreservesTargetIdentity() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = store(now);
        UUID accountUuid = UUID.randomUUID();
        UUID playerUuid = UUID.randomUUID();
        UUID issuerUuid = UUID.randomUUID();

        tickets.issue(accountUuid, playerUuid, "Target_1", true, "Admin", issuerUuid, "192.0.2.10");

        var ticket = tickets.redeem("Target_1", "192.0.2.10").orElseThrow();
        assertEquals(accountUuid, ticket.accountUuid());
        assertEquals(playerUuid, ticket.playerUuid());
        assertEquals("Target_1", ticket.name());
        assertTrue(ticket.original());
        assertEquals("Admin", ticket.issuerName());
        assertEquals(issuerUuid, ticket.issuerUuid());
        assertEquals("192.0.2.10", ticket.issuerAddress());
        assertEquals(Instant.parse("2026-12-02T12:01:00Z").toEpochMilli(), ticket.expiresAt());

        assertTrue(tickets.redeem("Target_1", "192.0.2.10").isEmpty());
        assertEquals(0, tickets.size());
    }

    @Test void matchesNameIgnoringCase() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = store(now);
        tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "MixedCase", false, "Admin", null, null);

        assertTrue(tickets.authorized("mixedCASE", "192.0.2.20"));
        assertEquals("MixedCase", tickets.redeem("MIXEDcase", "192.0.2.20").orElseThrow().name());
    }

    @Test void rejectsExpiredTicketWithoutSideEffects() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = store(now);
        tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "Expired", false, "Admin", null, null);

        now.set(now.get().plusSeconds(60));

        assertFalse(tickets.authorized("Expired", "192.0.2.30"));
        assertTrue(tickets.redeem("Expired", "192.0.2.30").isEmpty());
        assertEquals(0, tickets.size());
    }

    @Test void playerIssuedTicketIsBoundToIssuerAddress() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = store(now);
        UUID accountUuid = UUID.randomUUID();
        tickets.issue(accountUuid, accountUuid, "Bound", false, "Admin", UUID.randomUUID(), "192.0.2.40");

        assertFalse(tickets.authorized("Bound", "192.0.2.41"));
        assertTrue(tickets.redeem("Bound", "192.0.2.41").isEmpty());
        // A failed address does not burn the only use.
        assertEquals(accountUuid, tickets.redeem("Bound", "192.0.2.40").orElseThrow().accountUuid());
        assertTrue(tickets.redeem("Bound", "192.0.2.40").isEmpty());
    }

    @Test void consoleTicketHasNoAddressBinding() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = store(now);
        tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "Console", true, "CONSOLE", null, null);

        assertTrue(tickets.authorized("Console", "203.0.113.7"));
        assertTrue(tickets.redeem("Console", "203.0.113.7").isPresent());
    }

    @Test void replacingTargetInvalidatesPreviousTicket() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = store(now);
        UUID firstAccount = UUID.randomUUID();
        UUID secondAccount = UUID.randomUUID();
        tickets.issue(firstAccount, firstAccount, "Replaced", false, "Admin", null, null);
        tickets.issue(secondAccount, secondAccount, "Replaced", false, "Admin", null, null);

        assertEquals(secondAccount, tickets.redeem("Replaced", "192.0.2.50").orElseThrow().accountUuid());
    }

    @Test void clearRemovesPendingTickets() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = store(now);
        tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "Pending", false, "Admin", null, null);

        tickets.clear();

        assertFalse(tickets.authorized("Pending", "192.0.2.60"));
        assertTrue(tickets.redeem("Pending", "192.0.2.60").isEmpty());
    }
}
