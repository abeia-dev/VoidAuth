package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthPremiumClaimTest {
    @TempDir Path directory;

    @Test void stagedClaimNeedsVerifiedCompletionAndPreservesOfflineAccount() throws Exception {
        UUID offline = UUID.randomUUID();
        UUID premium = UUID.randomUUID();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("claim.db"), 1)) {
            assertTrue(store.insert(new VoidAuthAccount(offline, "ChangedName", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline));
            assertTrue(store.stagePremiumClaim(offline, premium, "ChangedName", 2000));
            assertTrue(store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium).isEmpty());
            assertFalse(store.completeVerifiedPremiumClaim(premium, "WrongName", 1000));
            assertFalse(store.completeVerifiedPremiumClaim(premium, "ChangedName", 2000));
            assertEquals(offline, store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline).orElseThrow());
            assertTrue(store.stagePremiumClaim(offline, premium, "ChangedName", 3000));
            assertTrue(store.completeVerifiedPremiumClaim(premium, "ChangedName", 2000));
            assertEquals(offline, store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium).orElseThrow());
            assertTrue(store.premiumAutoEnabled(offline));
            assertFalse(store.completeVerifiedPremiumClaim(premium, "ChangedName", 2000));
        }
    }

    @Test void verifiedJoinCompletesPendingUpgradeButExpiredRequestDoesNot() throws Exception {
        UUID offline = UUID.randomUUID();
        UUID premium = UUID.randomUUID();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("verified-upgrade.db"), 1)) {
            assertTrue(store.insert(new VoidAuthAccount(offline, "ChangedName", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline));
            var service = new VoidAuthPremiumAccountService(store,
                    java.time.Clock.fixed(java.time.Instant.ofEpochMilli(2_000), java.time.ZoneOffset.UTC));
            assertTrue(store.stagePremiumClaim(offline, premium, "ChangedName", 3_000));
            assertEquals(new VoidAuthPremiumAccountService.Resolution(offline, true),
                    service.resolve(premium, "ChangedName"));
            assertTrue(store.premiumAutoEnabled(offline));
        }
    }

    @Test void cancelAndCollisionNeverMoveAnotherAccount() throws Exception {
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        UUID premium = UUID.randomUUID();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("collision.db"), 1)) {
            assertTrue(store.insert(new VoidAuthAccount(first, "FirstUser", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, first));
            assertTrue(store.insert(new VoidAuthAccount(second, "SecondUser", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, second));
            assertFalse(store.stagePremiumClaim(first, premium, "SecondUser", 3000));
            assertTrue(store.stagePremiumClaim(first, premium, "FirstUser", 3000));
            assertFalse(store.stagePremiumClaim(second, premium, "SecondUser", 3000));
            assertTrue(store.cancelPremiumClaim(first));
            assertFalse(store.completeVerifiedPremiumClaim(premium, "FirstUser", 1000));
            // Anti-conflict: a pirata-first account cannot take the identity through
            // a bare bind after cancelling its claim; only a fresh staged claim
            // completed by a proved re-login (or /authmode) may migrate it.
            assertFalse(store.bindVerifiedIdentity(second, VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium));
            assertTrue(store.stagePremiumClaim(second, premium, "SecondUser", 3000));
            assertTrue(store.completeVerifiedPremiumClaim(premium, "SecondUser", 2000));
            assertFalse(store.stagePremiumClaim(first, premium, "FirstUser", 3000));
            assertEquals(second, store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium).orElseThrow());
        }
    }
}
