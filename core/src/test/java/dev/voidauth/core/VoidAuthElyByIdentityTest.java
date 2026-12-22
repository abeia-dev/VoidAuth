package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.time.Clock;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Ely.by identity binding in the account store and the premium account service. */
final class VoidAuthElyByIdentityTest {
    @TempDir Path directory;

    @Test void elyByKindRoundTripsThroughTheStoreWithoutTouchingTheEnum() throws Exception {
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("ely.db"), 1)) {
            UUID elyUuid = UUID.fromString("ffc8fdc9-5824-509e-8a57-c99b940fb996");
            assertTrue(accounts.insert(new VoidAuthAccount(elyUuid, "ElyPlayer", "!no-password", 1),
                    VoidAuthAccountStore.KIND_ELYBY, elyUuid));
            assertEquals(elyUuid, accounts.resolveIdentity(VoidAuthAccountStore.KIND_ELYBY, elyUuid).orElseThrow());
            assertEquals(elyUuid, accounts.findIdentity(VoidAuthAccountStore.KIND_ELYBY, elyUuid).orElseThrow());
            // The Ely.by UUID is not a Mojang identity: the JAVA_PREMIUM kind stays empty.
            assertTrue(accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, elyUuid).isEmpty());
            assertTrue(accounts.findByName("elyplayer").isPresent());
            // Ely.by-proven accounts count as original for the anti-abuse exemption.
            assertTrue(accounts.isPremiumOrOriginal(elyUuid));

            UUID pirate = UUID.randomUUID();
            assertTrue(accounts.insert(new VoidAuthAccount(pirate, "Pirate", "hash", 1)));
            assertFalse(accounts.isPremiumOrOriginal(pirate));
            // The already-bound Ely.by UUID cannot be re-bound to another account.
            assertFalse(accounts.bindVerifiedIdentity(pirate, VoidAuthAccountStore.KIND_ELYBY, elyUuid));
            assertEquals(elyUuid, accounts.resolveIdentity(VoidAuthAccountStore.KIND_ELYBY, elyUuid).orElseThrow());
        }
    }

    @Test void premiumServiceResolvesElyProofsUnderTheElyByKind() throws Exception {
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("svc.db"), 1)) {
            var service = new VoidAuthPremiumAccountService(accounts, Clock.systemUTC());
            UUID elyUuid = UUID.fromString("ffc8fdc9-5824-509e-8a57-c99b940fb996");
            var resolved = service.resolve(elyUuid, "ElyPlayer", VoidAuthAccountStore.KIND_ELYBY);
            assertEquals(elyUuid, resolved.accountUuid());
            assertTrue(resolved.automatic());
            assertEquals(elyUuid, accounts.resolveIdentity(VoidAuthAccountStore.KIND_ELYBY, elyUuid).orElseThrow());
            assertTrue(accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, elyUuid).isEmpty());
            assertTrue(accounts.isPremiumOrOriginal(elyUuid));

            // Same UUID through the Mojang entry point stays JAVA_PREMIUM (byte-for-byte old path).
            UUID mojangUuid = UUID.randomUUID();
            var mojangResolved = service.resolve(mojangUuid, "Notch");
            assertTrue(mojangResolved.automatic());
            assertEquals(mojangUuid,
                    accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, mojangUuid).orElseThrow());
            assertTrue(accounts.resolveIdentity(VoidAuthAccountStore.KIND_ELYBY, mojangUuid).isEmpty());

            // Anti-conflict: a pirata-first nickname denies a foreign Ely.by proof
            // outright (no password prompt); the holder's staged claim is the
            // only migration path and completes inside resolve().
            UUID offlineUuid = UUID.nameUUIDFromBytes("OfflinePlayer:Claimed".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            assertTrue(accounts.insert(new VoidAuthAccount(offlineUuid, "Claimed", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offlineUuid));
            UUID elyClaim = UUID.randomUUID();
            assertThrows(VoidAuthAccountStore.FirstFormConflictException.class,
                    () -> service.resolve(elyClaim, "Claimed", VoidAuthAccountStore.KIND_ELYBY));
            assertTrue(accounts.stageElyClaim(offlineUuid, elyClaim, "Claimed", 9_999_999_999L));
            var claimService = new VoidAuthPremiumAccountService(accounts,
                    Clock.fixed(java.time.Instant.ofEpochMilli(2_000), java.time.ZoneOffset.UTC));
            var completed = claimService.resolve(elyClaim, "Claimed", VoidAuthAccountStore.KIND_ELYBY);
            assertEquals(offlineUuid, completed.accountUuid());
            assertTrue(completed.automatic());
        }
    }
}
