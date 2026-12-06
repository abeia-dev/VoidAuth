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

    @Test void typedIssueCarriesTheExplicitIdentityKind() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = store(now);

        var bedrock = tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "TypedBedrock",
                VoidAuthAccountStore.IdentityKind.BEDROCK, "Admin", null, null);
        var original = tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "TypedOriginal",
                VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, "Admin", null, null);
        var pirata = tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "TypedPirata",
                VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, "Admin", null, null);

        assertEquals(VoidAuthAccountStore.IdentityKind.BEDROCK, bedrock.kind());
        assertFalse(bedrock.original());
        assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, original.kind());
        assertTrue(original.original());
        assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, pirata.kind());
        assertFalse(pirata.original());

        assertEquals(VoidAuthAccountStore.IdentityKind.BEDROCK,
                tickets.redeem("typedbedrock", "192.0.2.70").orElseThrow().kind());
    }

    @Test void bedrockTicketAuthorizesEntryLikeTheOtherKinds() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = store(now);
        tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "BedrockEntry",
                VoidAuthAccountStore.IdentityKind.BEDROCK, "Admin", null, null);

        assertTrue(tickets.authorized("BedrockEntry", "198.51.100.4"));
        var ticket = tickets.redeem("BEDROCKENTRY", "198.51.100.4").orElseThrow();
        assertEquals(VoidAuthAccountStore.IdentityKind.BEDROCK, ticket.kind());
        assertFalse(tickets.authorized("BedrockEntry", "198.51.100.4"));
    }

    @Test void consoleAndPlayerTicketsShareTheSameRedeemPath() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = store(now);
        // Console issuer and in-game issuer now store the same binding (none): the redeeming
        // address is not guaranteed to match the issuer's live socket address.
        tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "FromConsole", true, "CONSOLE", null, null);
        tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "FromPlayer", false, "Admin",
                UUID.randomUUID(), null);

        assertTrue(tickets.authorized("FromConsole", "203.0.113.7"));
        assertTrue(tickets.authorized("FromPlayer", "203.0.113.8"));
        assertTrue(tickets.redeem("FromConsole", "198.51.100.9").isPresent());
        assertTrue(tickets.redeem("FromPlayer", "198.51.100.10").isPresent());
    }

    @Test void configuredTtlIsHonoredAndReloadable() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = new VoidAuthImpersonationTicket(mutableClock(now), Duration.ofSeconds(45));
        tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "ShortTtl", false, "Admin", null, null);

        now.set(now.get().plusSeconds(44));
        assertTrue(tickets.authorized("ShortTtl", "192.0.2.80"));
        now.set(now.get().plusSeconds(1));
        assertFalse(tickets.authorized("ShortTtl", "192.0.2.80"));
        assertTrue(tickets.redeem("ShortTtl", "192.0.2.80").isEmpty());

        // Reload keeps pending tickets intact and only affects future issuances.
        tickets.updateTtl(Duration.ofSeconds(120));
        assertEquals(Duration.ofSeconds(120), tickets.ttl());
        tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "LongTtl", false, "Admin", null, null);
        now.set(now.get().plusSeconds(60));
        assertTrue(tickets.authorized("LongTtl", "192.0.2.81"));
        now.set(now.get().plusSeconds(59));
        assertTrue(tickets.authorized("LongTtl", "192.0.2.81"));
        now.set(now.get().plusSeconds(1));
        assertFalse(tickets.authorized("LongTtl", "192.0.2.81"));

        assertThrows(IllegalArgumentException.class, () -> tickets.updateTtl(Duration.ZERO));
    }

    @Test void expiryIsRenderedAsHumanReadableUtc() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = store(now);
        var ticket = tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "Logged", false, "Admin", null, null);

        assertEquals("2026-12-02T12:01:00Z", ticket.expiresAtUtc());
        assertEquals("2026-12-02T12:01:00Z",
                VoidAuthImpersonationTicket.formatUtc(Instant.parse("2026-12-02T12:01:00Z").toEpochMilli()));
        assertTrue(ticket.expiresAtUtc().endsWith("Z"));
        assertFalse(ticket.expiresAtUtc().matches(".*\\d{13}.*"));
    }

    @Test void addressMatchingIgnoresIpv6PresentationDifferences() {
        var now = new AtomicReference<>(Instant.parse("2026-12-02T12:00:00Z"));
        var tickets = store(now);
        tickets.issue(UUID.randomUUID(), UUID.randomUUID(), "DualStack", false, "Admin",
                UUID.randomUUID(), "::ffff:192.0.2.90");

        assertTrue(tickets.authorized("DualStack", "192.0.2.90"));
        assertTrue(tickets.authorized("DualStack", "::FFFF:192.0.2.90"));
        assertTrue(tickets.redeem("DualStack", "fe80::1%12").isEmpty());
        assertFalse(tickets.authorized("DualStack", "192.0.2.91"));
    }
}
