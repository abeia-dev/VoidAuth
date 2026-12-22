package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthElyClaimTest {
    @TempDir Path directory;

    @Test void namesCannotRepeatAcrossOfflinePremiumAndEly() throws Exception {
        UUID offline = UUID.randomUUID();
        UUID premium = UUID.randomUUID();
        UUID ely = UUID.randomUUID();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("cross-kind.db"), 1)) {
            assertTrue(store.insert(new VoidAuthAccount(offline, "CrossKind", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline));
            assertFalse(store.insert(new VoidAuthAccount(premium, "crosskind", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium));
            assertFalse(store.insert(new VoidAuthAccount(ely, "CROSSKIND", "hash", 1),
                    VoidAuthAccountStore.KIND_ELYBY, ely));
            assertEquals(offline, store.findByName("cRoSsKiNd").orElseThrow().uuid());
            assertTrue(store.find(premium).isEmpty());
            assertTrue(store.find(ely).isEmpty());
        }
    }

    @Test void stagedElyClaimCompletesOnlyForVerifiedElyLogin() throws Exception {
        UUID offline = UUID.randomUUID();
        UUID ely = UUID.randomUUID();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("ely-claim.db"), 1)) {
            assertTrue(store.insert(new VoidAuthAccount(offline, "ElyUser", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline));
            assertFalse(store.stageElyClaim(offline, ely, "WrongName", 3000));
            assertTrue(store.stageElyClaim(offline, ely, "ElyUser", 3000));
            assertTrue(store.resolveIdentity(VoidAuthAccountStore.KIND_ELYBY, ely).isEmpty());
            assertFalse(store.completeVerifiedElyClaim(ely, "ElyUser", 3000));
            assertTrue(store.stageElyClaim(offline, ely, "ElyUser", 4000));
            assertTrue(store.completeVerifiedElyClaim(ely, "elyuser", 3000));
            assertEquals(offline, store.resolveIdentity(VoidAuthAccountStore.KIND_ELYBY, ely).orElseThrow());
            assertTrue(store.premiumAutoEnabled(offline));
            assertFalse(store.completeVerifiedElyClaim(ely, "ElyUser", 3000));
        }
    }

    @Test void directElyBindEnablesPremiumAuto() throws Exception {
        // Regression: enablePremiumAuto used to require a JAVA_PREMIUM identity row, so the
        // direct /elyby branch bound the identity but then reported failure and never enabled
        // auto-login for Ely.by accounts. Anti-conflict: a pirata-first account can no
        // longer take a verified identity through a bare bind; the holder's staged
        // Ely.by claim (proved re-login) is the only path, and it enables auto-login.
        UUID offline = UUID.randomUUID();
        UUID ely = UUID.randomUUID();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("ely-direct.db"), 1)) {
            assertTrue(store.insert(new VoidAuthAccount(offline, "DirectEly", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline));
            assertFalse(store.enablePremiumAuto(offline, ely));
            assertFalse(store.bindVerifiedIdentity(offline, VoidAuthAccountStore.KIND_ELYBY, ely));
            assertTrue(store.stageElyClaim(offline, ely, "DirectEly", 9_999_999_999L));
            assertTrue(store.completeVerifiedElyClaim(ely, "DirectEly", 1_000));
            assertTrue(store.enablePremiumAuto(offline, ely));
            assertTrue(store.premiumAutoEnabled(offline));
            assertTrue(store.enablePremiumAuto(offline, ely));
            assertTrue(store.bindVerifiedIdentity(offline, VoidAuthAccountStore.KIND_ELYBY, ely));
        }
    }

    @Test void elyResolveCompletesClaimAndCancelDropsIt() throws Exception {
        UUID offline = UUID.randomUUID();
        UUID ely = UUID.randomUUID();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("ely-resolve.db"), 1)) {
            assertTrue(store.insert(new VoidAuthAccount(offline, "ElyUser", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline));
            var service = new VoidAuthPremiumAccountService(store,
                    java.time.Clock.fixed(java.time.Instant.ofEpochMilli(2_000), java.time.ZoneOffset.UTC));
            assertTrue(store.stageElyClaim(offline, ely, "ElyUser", 3000));
            assertEquals(new VoidAuthPremiumAccountService.Resolution(offline, true),
                    service.resolve(ely, "ElyUser", VoidAuthAccountStore.KIND_ELYBY));
            assertTrue(store.premiumAutoEnabled(offline));

            UUID second = UUID.randomUUID();
            UUID secondEly = UUID.randomUUID();
            assertTrue(store.insert(new VoidAuthAccount(second, "SecondEly", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, second));
            assertTrue(store.stageElyClaim(second, secondEly, "SecondEly", 3000));
            assertTrue(store.cancelElyClaim(second));
            assertFalse(store.completeVerifiedElyClaim(secondEly, "SecondEly", 2000));
        }
    }
}
