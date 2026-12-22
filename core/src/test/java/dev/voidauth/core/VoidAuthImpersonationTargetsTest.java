package dev.voidauth.core;

import java.sql.SQLException;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

final class VoidAuthImpersonationTargetsTest {
    @TempDir java.nio.file.Path directory;

    private static VoidAuthProfileVerifier verifier(VoidAuthProfileVerifier.Status status, UUID uuid, String name) {
        return new VoidAuthProfileVerifier() {
            @Override public Result lookup(String lookupName) {
                return new Result(status, uuid, name);
            }

            @Override public Result hasJoined(String joinedName, UUID joinedUuid, String serverIdHash) {
                return new Result(status, joinedUuid, joinedName);
            }
        };
    }

    private static VoidAuthProfileVerifier unavailableVerifier() {
        return verifier(VoidAuthProfileVerifier.Status.UNAVAILABLE, null, null);
    }

    private VoidAuthAccountStore store() throws Exception {
        return VoidAuthAccountStore.sqlite(directory.resolve("targets-" + UUID.randomUUID() + ".db"), 1);
    }

    private void seed(VoidAuthAccountStore accounts) throws SQLException {
        long now = 1_800_000_000_000L;
        // Plain pirata account: registered password, offline-form UUID, no linked identities.
        accounts.insert(new VoidAuthAccount(VoidAuthImpersonationTargets.offlineUuid("Pirata1"),
                "Pirata1", "$2a$pirata", now));
        // Upgraded pirata: offline-form UUID with a linked premium identity (the misclassification case).
        // Seeded through the holder's staged claim (proved re-login), the only
        // cross-family migration path left after the first-login anti-conflict.
        UUID upgradedUuid = VoidAuthImpersonationTargets.offlineUuid("Upgraded1");
        UUID upgradedPremium = UUID.fromString("6f1c0b8e-1111-4a2b-9c3d-4e5f60718293");
        accounts.insert(new VoidAuthAccount(upgradedUuid, "Upgraded1", "$2a$upgraded", now),
                VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, upgradedUuid);
        assertTrue(accounts.stagePremiumClaim(upgradedUuid, upgradedPremium, "Upgraded1", now + 60_000_000L));
        assertTrue(accounts.completeVerifiedPremiumClaim(upgradedPremium, "Upgraded1", now));
        // Original account created through the premium flow: premium-form UUID and bound identity.
        UUID originalPremium = UUID.fromString("1a2b3c4d-2222-4b3c-8d4e-5f60718294a5");
        accounts.insert(new VoidAuthAccount(originalPremium, "Original1", "$2a$original", now),
                VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, originalPremium);
        // Bedrock account with its Floodgate-form identity bound.
        UUID bedrockUuid = UUID.fromString("00000000-0000-0000-0009-01f64f21d0c8");
        accounts.insert(new VoidAuthAccount(bedrockUuid, "Bedrock1", "$2a$bedrock", now),
                VoidAuthAccountStore.IdentityKind.BEDROCK, bedrockUuid);
    }

    @Test void typedVariantsResolveTheRightIdentityKind() throws Exception {
        try (var accounts = store()) {
            seed(accounts);
            var targets = new VoidAuthImpersonationTargets(accounts, unavailableVerifier());

            var pirata = targets.resolve("Pirata1", VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE);
            assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, pirata.kind());
            assertFalse(pirata.original());
            assertEquals(VoidAuthImpersonationTargets.offlineUuid("Pirata1"), pirata.playerUuid());

            var original = targets.resolve("Original1", VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM);
            assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, original.kind());
            assertTrue(original.original());

            var bedrock = targets.resolve("Bedrock1", VoidAuthAccountStore.IdentityKind.BEDROCK);
            assertEquals(VoidAuthAccountStore.IdentityKind.BEDROCK, bedrock.kind());
            assertFalse(bedrock.original());
            assertEquals(UUID.fromString("00000000-0000-0000-0009-01f64f21d0c8"), bedrock.playerUuid());
            assertEquals("Bedrock1", bedrock.name());
        }
    }

    @Test void typedVariantBeatsTheStoredIdentity() throws Exception {
        try (var accounts = store()) {
            seed(accounts);
            var targets = new VoidAuthImpersonationTargets(accounts, unavailableVerifier());

            var asPirata = targets.resolve("Upgraded1", VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE);
            assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, asPirata.kind());
            assertEquals(VoidAuthImpersonationTargets.offlineUuid("Upgraded1"), asPirata.playerUuid());

            var asOriginal = targets.resolve("Upgraded1", VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM);
            assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, asOriginal.kind());
            assertEquals(UUID.fromString("6f1c0b8e-1111-4a2b-9c3d-4e5f60718293"), asOriginal.playerUuid());
        }
    }

    @Test void bareFormKeepsWorkingFromTheStoredIdentity() throws Exception {
        try (var accounts = store()) {
            seed(accounts);
            var targets = new VoidAuthImpersonationTargets(accounts, unavailableVerifier());

            assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE,
                    targets.resolve("Pirata1", null).kind());
            // Corrected inference: a pirata account with a linked premium identity is still a
            // pirata account; the bare form must not treat it as original.
            var upgraded = targets.resolve("Upgraded1", null);
            assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, upgraded.kind());
            assertEquals(VoidAuthImpersonationTargets.offlineUuid("Upgraded1"), upgraded.accountUuid());
            assertEquals(VoidAuthImpersonationTargets.offlineUuid("Upgraded1"), upgraded.playerUuid());

            var original = targets.resolve("Original1", null);
            assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, original.kind());
            assertEquals(UUID.fromString("1a2b3c4d-2222-4b3c-8d4e-5f60718294a5"), original.playerUuid());

            assertEquals(VoidAuthAccountStore.IdentityKind.BEDROCK,
                    targets.resolve("Bedrock1", null).kind());
        }
    }

    @Test void bareFormWithoutAccountInfersFromMojangEvidence() throws Exception {
        try (var accounts = store()) {
            seed(accounts);
            UUID freshPremium = UUID.fromString("7a8b9c0d-3333-4c4d-9e5f-60718295a6b7");

            var premiumTargets = new VoidAuthImpersonationTargets(accounts,
                    verifier(VoidAuthProfileVerifier.Status.PREMIUM, freshPremium, "FreshName"));
            var premium = premiumTargets.resolve("FreshName", null);
            assertNotNull(premium);
            assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium.kind());
            assertTrue(premium.original());
            assertEquals(freshPremium, premium.accountUuid());
            assertEquals(freshPremium, premium.playerUuid());

            var offlineTargets = new VoidAuthImpersonationTargets(accounts,
                    verifier(VoidAuthProfileVerifier.Status.OFFLINE, null, null));
            var pirata = offlineTargets.resolve("FreshName", null);
            assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, pirata.kind());
            assertEquals(VoidAuthImpersonationTargets.offlineUuid("FreshName"), pirata.playerUuid());

            // Never default blindly: no evidence, no target.
            assertNull(new VoidAuthImpersonationTargets(accounts, unavailableVerifier())
                    .resolve("FreshName", null));
            assertNull(new VoidAuthImpersonationTargets(accounts, null).resolve("FreshName", null));
        }
    }

    @Test void typedBedrockWithoutStoredAccountIsFailClosed() throws Exception {
        try (var accounts = store()) {
            seed(accounts);
            var targets = new VoidAuthImpersonationTargets(accounts,
                    verifier(VoidAuthProfileVerifier.Status.PREMIUM,
                            UUID.fromString("7a8b9c0d-3333-4c4d-9e5f-60718295a6b7"), "Ghost"));
            // No Floodgate identity can be presented for a nickname that was never registered.
            assertNull(targets.resolve("Ghost", VoidAuthAccountStore.IdentityKind.BEDROCK));

            var unavailable = new VoidAuthImpersonationTargets(accounts, unavailableVerifier());
            assertNull(unavailable.resolve("Ghost", VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM));

            var pirata = unavailable.resolve("Ghost", VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE);
            assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, pirata.kind());
            assertEquals(VoidAuthImpersonationTargets.offlineUuid("Ghost"), pirata.playerUuid());
        }
    }

    @Test void bedrockTargetIssuesAndRedeemsAWorkingTicket() throws Exception {
        try (var accounts = store()) {
            seed(accounts);
            var targets = new VoidAuthImpersonationTargets(accounts, unavailableVerifier());
            var target = targets.resolve("Bedrock1", VoidAuthAccountStore.IdentityKind.BEDROCK);

            var now = new java.util.concurrent.atomic.AtomicReference<>(java.time.Instant
                    .parse("2026-12-02T12:00:00Z"));
            var tickets = new VoidAuthImpersonationTicket(new java.time.Clock() {
                @Override public java.time.ZoneId getZone() { return java.time.ZoneOffset.UTC; }
                @Override public java.time.Clock withZone(java.time.ZoneId zone) { return this; }
                @Override public java.time.Instant instant() { return now.get(); }
            }, java.time.Duration.ofSeconds(60));
            var ticket = tickets.issue(target.accountUuid(), target.playerUuid(), target.name(),
                    target.kind(), "Admin", UUID.randomUUID(), null);

            assertEquals(VoidAuthAccountStore.IdentityKind.BEDROCK, ticket.kind());
            assertTrue(tickets.authorized("Bedrock1", "203.0.113.20"));
            assertEquals(VoidAuthAccountStore.IdentityKind.BEDROCK,
                    tickets.redeem("bedrock1", "203.0.113.20").orElseThrow().kind());
        }
    }

    @Test void parseKindMapsTheTypedVariants() {
        assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE,
                VoidAuthImpersonationTargets.parseKind("pirata"));
        assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE,
                VoidAuthImpersonationTargets.parseKind("PIRATA"));
        assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM,
                VoidAuthImpersonationTargets.parseKind("original"));
        assertEquals(VoidAuthAccountStore.IdentityKind.BEDROCK,
                VoidAuthImpersonationTargets.parseKind("bedrock"));
        assertNull(VoidAuthImpersonationTargets.parseKind("steve"));
        assertNull(VoidAuthImpersonationTargets.parseKind(null));
    }
}
