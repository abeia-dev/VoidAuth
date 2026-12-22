package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthPremiumNameServiceTest {
    @TempDir Path directory;

    @Test void verifiedRenameUpdatesStoredNameAndKeepsAccountData() throws Exception {
        UUID premium = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("rename.db"), 1)) {
            assertEquals(new VoidAuthPremiumAccountService.Resolution(premium, true),
                    new VoidAuthPremiumAccountService(accounts, Clock.systemUTC()).resolve(premium, "Player"));
            assertTrue(accounts.enablePremiumAuto(premium, premium));
            assertTrue(accounts.saveRecovery(premium, new byte[48], 1));
            assertTrue(accounts.rememberTrust(premium, "a".repeat(64), "b".repeat(64), 1000));

            var outcome = new VoidAuthPremiumNameService(accounts).sync(premium, "Player1");
            assertEquals(VoidAuthPremiumNameService.Outcome.RENAMED, outcome.outcome());
            assertEquals("Player", outcome.previousName());
            assertEquals("Player1", outcome.requestedName());

            // Same account row: the UUID, identity, premium auto-login grant, 2FA recovery and
            // trusted login survive untouched because everything keys off the account UUID.
            assertEquals("Player1", accounts.find(premium).orElseThrow().name());
            assertEquals(premium, accounts.resolveIdentity(
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium).orElseThrow());
            assertTrue(accounts.premiumAutoEnabled(premium));
            assertTrue(accounts.recovery(premium).isPresent());
            assertTrue(accounts.trust(premium).isPresent());
            assertEquals(premium, accounts.findByName("Player1").orElseThrow().uuid());
            assertTrue(accounts.findByName("Player").isEmpty());
        }
    }

    @Test void nameCollisionKeepsBothAccountsUntouched() throws Exception {
        UUID premium = UUID.randomUUID();
        UUID other = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("collision.db"), 1)) {
            assertTrue(accounts.insert(new VoidAuthAccount(premium, "Player", "hash-a", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium));
            assertTrue(accounts.insert(new VoidAuthAccount(other, "Player1", "hash-b", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, other));

            assertEquals(VoidAuthPremiumNameService.Outcome.NAME_TAKEN,
                    new VoidAuthPremiumNameService(accounts).sync(premium, "Player1").outcome());

            assertEquals("Player", accounts.find(premium).orElseThrow().name());
            var untouched = accounts.find(other).orElseThrow();
            assertEquals("Player1", untouched.name());
            assertEquals("hash-b", untouched.passwordHash());
            assertEquals(other, accounts.findByName("Player1").orElseThrow().uuid());
            assertEquals(premium, accounts.findByName("Player").orElseThrow().uuid());
        }
    }

    @Test void invalidNamesAreRejectedWithoutTouchingTheStore() throws Exception {
        UUID premium = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("invalid.db"), 1)) {
            assertTrue(accounts.insert(new VoidAuthAccount(premium, "Player", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium));
            var rename = new VoidAuthPremiumNameService(accounts);
            for (String bad : new String[] {null, "", "ab", "way-too-long-name", "bad name", "jõão", "Player1!"})
                assertEquals(VoidAuthPremiumNameService.Outcome.INVALID_NAME,
                        rename.sync(premium, bad).outcome(), String.valueOf(bad));
            assertEquals("Player", accounts.find(premium).orElseThrow().name());
        }
    }

    @Test void offlineAccountsAreNeverRenamedByThisService() throws Exception {
        UUID offline = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("offline.db"), 1)) {
            assertTrue(accounts.insert(new VoidAuthAccount(offline, "Pirate", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline));
            // No verified JAVA_PREMIUM identity links this offline UUID, so nothing is renamed.
            assertEquals(VoidAuthPremiumNameService.Outcome.UNKNOWN_ACCOUNT,
                    new VoidAuthPremiumNameService(accounts).sync(offline, "RenamedPirate").outcome());
            assertEquals("Pirate", accounts.find(offline).orElseThrow().name());
            assertEquals(offline, accounts.findByName("Pirate").orElseThrow().uuid());
        }
    }

    @Test void renameIsIdempotentWhenTheStoredNameAlreadyMatches() throws Exception {
        UUID premium = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("idempotent.db"), 1)) {
            assertTrue(accounts.insert(new VoidAuthAccount(premium, "Player1", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium));
            var outcome = new VoidAuthPremiumNameService(accounts).sync(premium, "Player1");
            assertEquals(VoidAuthPremiumNameService.Outcome.UNCHANGED, outcome.outcome());
            assertEquals("Player1", outcome.previousName());
            assertEquals("Player1", accounts.find(premium).orElseThrow().name());
            assertEquals(premium, accounts.findByName("player1").orElseThrow().uuid());
        }
    }

    @Test void disabledServiceNeverTouchesTheStore() throws Exception {
        UUID premium = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("disabled.db"), 1)) {
            assertTrue(accounts.insert(new VoidAuthAccount(premium, "Player", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium));
            assertEquals(VoidAuthPremiumNameService.Outcome.DISABLED,
                    new VoidAuthPremiumNameService(accounts, false).sync(premium, "Player1").outcome());
            assertEquals("Player", accounts.find(premium).orElseThrow().name());
        }
    }

    @Test void upgradedOfflineAccountIsRenamedThroughItsPremiumIdentity() throws Exception {
        UUID offline = UUID.randomUUID();
        UUID premium = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("upgrade.db"), 1)) {
            assertTrue(accounts.insert(new VoidAuthAccount(offline, "BoughtGame", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline));
            // Anti-conflict: the premium identity joins only through the holder's
            // staged claim (completed by a proved re-login), never a bare bind.
            assertTrue(accounts.stagePremiumClaim(offline, premium, "BoughtGame", 9_999_999_999L));
            assertTrue(accounts.completeVerifiedPremiumClaim(premium, "BoughtGame", 1_000));
            var outcome = new VoidAuthPremiumNameService(accounts).sync(premium, "BoughtGame2");
            assertEquals(VoidAuthPremiumNameService.Outcome.RENAMED, outcome.outcome());
            assertEquals("BoughtGame", outcome.previousName());
            assertEquals("BoughtGame2", accounts.find(offline).orElseThrow().name());
            assertEquals(offline, accounts.findByName("boughtgame2").orElseThrow().uuid());
        }
    }

    @Test void caseOnlyRenameKeepsTheReservedNameKey() throws Exception {
        UUID premium = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("case.db"), 1)) {
            assertTrue(accounts.insert(new VoidAuthAccount(premium, "Player", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium));
            assertEquals(VoidAuthPremiumNameService.Outcome.RENAMED,
                    new VoidAuthPremiumNameService(accounts).sync(premium, "PLAYER").outcome());
            assertEquals("PLAYER", accounts.find(premium).orElseThrow().name());
            assertEquals(premium, accounts.findByName("player").orElseThrow().uuid());
        }
    }

    @Test void renameResultIsAtomicWhenTheNameKeyVanishesMidway() throws Exception {
        UUID premium = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("atomic.db"), 1)) {
            assertTrue(accounts.insert(new VoidAuthAccount(premium, "Player", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium));
            // A missing name key does not prevent the rename; the transaction repairs it.
            try (var connection = java.sql.DriverManager.getConnection(
                    "jdbc:sqlite:" + directory.resolve("atomic.db").toAbsolutePath());
                    var statement = connection.createStatement()) {
                statement.executeUpdate("DELETE FROM account_name_keys");
            }
            assertEquals(VoidAuthAccountStore.RenameResult.RENAMED,
                    accounts.rename(premium, "Player1"));
            assertEquals("Player1", accounts.find(premium).orElseThrow().name());
            assertEquals(premium, accounts.findByName("player1").orElseThrow().uuid());
        }
    }

    @Test void configOptionDefaultsToEnabledAndParsesFalse() throws Exception {
        Files.writeString(directory.resolve("disabled.yml"),
                "authentication:\n  rename-original-nick: false\n");
        assertFalse(VoidAuthPremiumNameService.renameEnabled(directory.resolve("disabled.yml")));
        Files.writeString(directory.resolve("enabled.yml"),
                "authentication:\n  rename-original-nick: true\n");
        assertTrue(VoidAuthPremiumNameService.renameEnabled(directory.resolve("enabled.yml")));
        Files.writeString(directory.resolve("partial.yml"), "language: pt-BR\n");
        assertTrue(VoidAuthPremiumNameService.renameEnabled(directory.resolve("partial.yml")));
        Files.writeString(directory.resolve("broken.yml"), "authentication: 42\n");
        assertTrue(VoidAuthPremiumNameService.renameEnabled(directory.resolve("broken.yml")));
        assertTrue(VoidAuthPremiumNameService.renameEnabled(directory.resolve("missing.yml")));
    }

    @Test void renameRejectsInvalidInputAndUnknownAccounts() throws Exception {
        UUID premium = UUID.randomUUID();
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("guard.db"), 1)) {
            assertTrue(accounts.insert(new VoidAuthAccount(premium, "Player", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium));
            assertThrows(IllegalArgumentException.class, () -> accounts.rename(premium, "no"));
            assertThrows(IllegalArgumentException.class, () -> accounts.rename(premium, null));
            assertEquals(VoidAuthAccountStore.RenameResult.NOT_FOUND,
                    accounts.rename(UUID.randomUUID(), "Player2"));
            assertEquals("Player", accounts.find(premium).orElseThrow().name());
        }
    }
}
