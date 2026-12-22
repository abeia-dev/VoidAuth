package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthAccountIdentityTest {
    @TempDir Path directory;

    @Test void registrationAtomicallyBindsTheVerifiedIdentity() throws Exception {
        UUID offline = UUID.randomUUID();
        UUID premium = UUID.randomUUID();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("registration.db"), 1)) {
            var service = new VoidAuthAuthService(store, new VoidAuthPasswordStorage(8192, 1, 1),
                    java.time.Clock.systemUTC());
            assertEquals(VoidAuthAuthService.Result.SUCCESS, service.register(offline, "LocalUser",
                    "strong-password".toCharArray(), "strong-password".toCharArray(),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE));
            assertEquals(offline, store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline).orElseThrow());
            assertTrue(store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, offline).isEmpty());
            assertEquals(VoidAuthAuthService.Result.SUCCESS, service.register(premium, "PremiumUser",
                    "strong-password".toCharArray(), "strong-password".toCharArray()));
            assertEquals(premium, store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium).orElseThrow());
            UUID rejected = UUID.randomUUID();
            assertFalse(store.insert(new VoidAuthAccount(rejected, "RejectedUser", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium));
            assertTrue(store.find(rejected).isEmpty());
            assertTrue(store.findByName("RejectedUser").isEmpty());
        }
    }

    @Test void oneAccountCanBindOfflineAndVerifiedPremiumIdentityWithoutCollisions() throws Exception {
        UUID account = UUID.randomUUID();
        UUID otherAccount = UUID.randomUUID();
        UUID offlineIdentity = UUID.randomUUID();
        UUID premiumIdentity = UUID.randomUUID();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("identities.db"), 1)) {
            // First-login anti-conflict: an unbound (legacy/import placeholder) account
            // may bind its first family; the second family only joins through the
            // staged-claim / switch completion paths inside resolve() (holder proved).
            // These direct binds exercise the placeholder path in both orders.
            assertTrue(store.insert(new VoidAuthAccount(account, "FirstUser", "first-hash", 1)));
            assertTrue(store.insert(new VoidAuthAccount(otherAccount, "OtherUser", "other-hash", 1)));
            assertTrue(store.bindVerifiedIdentity(account, VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offlineIdentity));
            assertFalse(store.bindVerifiedIdentity(account, VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premiumIdentity));
            assertEquals(account, store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offlineIdentity).orElseThrow());
            // The verified family may still join the same holder account both ways
            // (Mojang <-> Ely.by), and a placeholder may fix its first family.
            assertTrue(store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premiumIdentity).isEmpty());
            UUID mojangIdentity = UUID.randomUUID();
            assertTrue(store.bindVerifiedIdentity(otherAccount, VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, mojangIdentity));
            assertTrue(store.bindVerifiedIdentity(otherAccount, VoidAuthAccountStore.KIND_ELYBY, premiumIdentity));
            assertFalse(store.bindVerifiedIdentity(otherAccount, VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premiumIdentity));
            assertFalse(store.bindVerifiedIdentity(account, VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, UUID.randomUUID()));
            assertTrue(store.updateHash(account, "first-hash", "changed-hash"));
            assertEquals(otherAccount, store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, mojangIdentity).orElseThrow());
            assertTrue(store.delete(account, "changed-hash"));
            assertTrue(store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offlineIdentity).isEmpty());
            assertTrue(store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premiumIdentity).isEmpty());
        }
    }

    @Test void resumesPartiallyAppliedIdentityMigration() throws Exception {
        Path file = directory.resolve("partial.db");
        UUID account = UUID.randomUUID();
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + file);
                var sql = connection.createStatement()) {
            sql.executeUpdate("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY)");
            sql.executeUpdate("INSERT INTO schema_migrations VALUES (1), (2), (3)");
            sql.executeUpdate("CREATE TABLE accounts (uuid VARCHAR(36) PRIMARY KEY, name VARCHAR(16) NOT NULL UNIQUE, password_hash VARCHAR(256) NOT NULL, created_at BIGINT NOT NULL)");
            sql.executeUpdate("CREATE TABLE account_identities (kind VARCHAR(16) NOT NULL, external_uuid VARCHAR(36) NOT NULL, account_uuid VARCHAR(36) NOT NULL, PRIMARY KEY (kind, external_uuid), UNIQUE (kind, account_uuid))");
            try (var insert = connection.prepareStatement("INSERT INTO accounts VALUES (?, 'PartialUser', 'hash', 1)")) {
                insert.setString(1, account.toString());
                insert.executeUpdate();
            }
            try (var insert = connection.prepareStatement("INSERT INTO account_identities VALUES ('JAVA_PREMIUM', ?, ?)")) {
                insert.setString(1, account.toString());
                insert.setString(2, account.toString());
                insert.executeUpdate();
            }
        }
        try (var store = VoidAuthAccountStore.sqlite(file, 1)) {
            assertEquals(account, store.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, account).orElseThrow());
        }
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + file);
                var sql = connection.createStatement();
                var rows = sql.executeQuery("SELECT COUNT(*) FROM account_identities")) {
            assertTrue(rows.next());
            assertEquals(1, rows.getInt(1));
        }
    }
}
