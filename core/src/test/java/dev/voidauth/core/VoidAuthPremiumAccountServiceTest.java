package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.time.Clock;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthPremiumAccountServiceTest {
    @TempDir Path directory;

    @Test void verifiedFirstJoinCreatesAccountAndRejoinsAutomatically() throws Exception {
        UUID original = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("original.db"), 1)) {
            var service = new VoidAuthPremiumAccountService(accounts, Clock.systemUTC());
            assertEquals(new VoidAuthPremiumAccountService.Resolution(original, true),
                    service.resolve(original, "OriginalUser"));
            assertEquals(new VoidAuthPremiumAccountService.Resolution(original, true),
                    service.resolve(original, "OriginalUser"));
            var account = accounts.find(original).orElseThrow();
            assertFalse(new VoidAuthPasswordStorage().verify("guessed-password".toCharArray(),
                    account.passwordHash()));
        }
    }

    @Test void firstFormOfflineAccountDeniesVerifiedJoin() throws Exception {
        UUID offline = UUID.randomUUID();
        UUID original = UUID.randomUUID();
        UUID ely = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("offline-first.db"), 1)) {
            assertTrue(accounts.insert(new VoidAuthAccount(offline, "PirateNick", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline));
            var service = new VoidAuthPremiumAccountService(accounts, Clock.systemUTC());
            // Anti-conflict: the pirata nickname is fixed; neither Mojang nor Ely.by
            // proof opens a password prompt on it, and the account stays untouched.
            assertThrows(VoidAuthAccountStore.FirstFormConflictException.class,
                    () -> service.resolve(original, "PirateNick"));
            assertThrows(VoidAuthAccountStore.FirstFormConflictException.class,
                    () -> service.resolve(ely, "piratenick", VoidAuthAccountStore.KIND_ELYBY));
            assertTrue(accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, original).isEmpty());
            assertTrue(accounts.resolveIdentity(VoidAuthAccountStore.KIND_ELYBY, ely).isEmpty());
            assertFalse(accounts.hasForeignJavaForm(offline, VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE.name()));
            // The only exits are deletion (frees the nick) or the holder's own
            // /authmode switch (authenticated session + proved target identity).
            assertTrue(accounts.delete(offline, "hash"));
            assertEquals(new VoidAuthPremiumAccountService.Resolution(original, true),
                    service.resolve(original, "PirateNick"));
        }
    }

    @Test void firstFormVerifiedAccountDeniesOfflineAdmission() throws Exception {
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("verified-first.db"), 1)) {
            var verified = UUID.randomUUID();
            var service = new VoidAuthPremiumAccountService(accounts, Clock.systemUTC());
            assertEquals(new VoidAuthPremiumAccountService.Resolution(verified, true),
                    service.resolve(verified, "OriginalNick"));
            // Offline admission under the verified name is reserved (even with the
            // canonical offline UUID derived from the name itself).
            var verifier = new VoidAuthProfileVerifier() {
                @Override public Result lookup(String name) {
                    return new Result(VoidAuthProfileVerifier.Status.OFFLINE, null, name);
                }
                @Override public Result hasJoined(String name, UUID expectedUuid, String serverIdHash) {
                    throw new UnsupportedOperationException();
                }
            };
            var admission = new VoidAuthOfflineAdmission(accounts, verifier);
            assertEquals(VoidAuthOfflineAdmission.Decision.NAME_RESERVED,
                    admission.check("OriginalNick", VoidAuthLegacyImport.offlineUuid("OriginalNick")));
            // The other verified family member can still prove the same holder.
            var ely = UUID.randomUUID();
            assertEquals(new VoidAuthPremiumAccountService.Resolution(verified, false),
                    service.resolve(ely, "OriginalNick", VoidAuthAccountStore.KIND_ELYBY));
            assertTrue(accounts.bindVerifiedIdentity(verified, VoidAuthAccountStore.KIND_ELYBY, ely));
            assertEquals(new VoidAuthPremiumAccountService.Resolution(verified, true),
                    service.resolve(ely, "OriginalNick", VoidAuthAccountStore.KIND_ELYBY));
        }
    }

    @Test void holderLinkingStaysAvailableOnlyThroughClaimOrSwitch() throws Exception {
        UUID offline = UUID.randomUUID();
        UUID original = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("migrate.db"), 1)) {
            assertTrue(accounts.insert(new VoidAuthAccount(offline, "MigrateUser", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline));
            // Direct cross-family binds are refused even for the holder's session:
            // linking needs a staged claim completed by a proved re-login, or
            // /authmode with both proofs.
            assertFalse(accounts.bindVerifiedIdentity(offline,
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, original));
            assertTrue(accounts.stagePremiumClaim(offline, original, "MigrateUser", 9_999_999_999L));
            var service = new VoidAuthPremiumAccountService(accounts,
                    Clock.fixed(java.time.Instant.ofEpochMilli(2_000), java.time.ZoneOffset.UTC));
            assertEquals(new VoidAuthPremiumAccountService.Resolution(offline, true),
                    service.resolve(original, "MigrateUser"));
        }
    }
}
