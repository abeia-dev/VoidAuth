package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.UUID;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Imports accounts from foreign plugin databases without ever overwriting an existing account. */
final class VoidAuthLegacyImportTest {
    @TempDir Path directory;

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-02T12:00:00Z"), ZoneOffset.UTC);
    private final VoidAuthPasswordStorage storage = new VoidAuthPasswordStorage(8192, 1, 1);

    private VoidAuthAccountStore target() throws Exception {
        return VoidAuthAccountStore.sqlite(directory.resolve("target-" + UUID.randomUUID() + ".db"), 1);
    }

    /** Creates a SQLite database with the given DDL and inserts, so every source is a real file. */
    private Path fixture(String name, String ddl, String... inserts) throws Exception {
        Path file = directory.resolve(name);
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
                Statement statement = connection.createStatement()) {
            statement.execute(ddl);
            for (String insert : inserts) statement.execute(insert);
        }
        return file;
    }

    private static String bcrypt(String password) {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return OpenBSDBCrypt.generate(password.toCharArray(), salt, 4);
    }

    private static String sha256Hex(String value) throws Exception {
        return java.util.HexFormat.of().formatHex(
                java.security.MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    }

    @Test void importsOpenLoginBcryptAndSha256() throws Exception {
        String steveHash = bcrypt("steve-pass");
        String alexHash = sha256Hex("alex-pass");
        Path file = fixture("openlogin.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT, address TEXT,"
                        + " lastlogin INTEGER, regdate INTEGER)",
                "INSERT INTO openlogin VALUES ('Steve', 'Steve', '" + steveHash + "', '1.2.3.4', 100, 1700000000)",
                "INSERT INTO openlogin VALUES ('Alex', 'Alex', '" + alexHash + "', '1.2.3.5', 101, 1700000001)");
        UUID steveUuid = VoidAuthLegacyImport.offlineUuid("Steve");
        try (var target = target()) {
            var result = new VoidAuthLegacyImport(target, storage, CLOCK).run(
                    VoidAuthLegacyImport.Source.OPENLOGIN, file);
            assertEquals(2, result.accountsImported());
            var steve = target.findByName("Steve").orElseThrow();
            assertEquals(steveUuid, steve.uuid());
            assertEquals("{BCRYPT}" + steveHash, steve.passwordHash());
            assertTrue(VoidAuthLegacyHash.verifyWith("steve-pass".toCharArray(), steve.passwordHash(), storage));
            var alex = target.findByName("Alex").orElseThrow();
            assertEquals("{SHA256}" + alexHash, alex.passwordHash());
            assertTrue(target.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, steveUuid).isPresent());
        }
    }

    @Test void importsLibreLoginTable() throws Exception {
        Path file = fixture("librelogin.db",
                "CREATE TABLE librelogin (name TEXT, realname TEXT, password TEXT, address TEXT,"
                        + " lastlogin INTEGER, regdate INTEGER)",
                "INSERT INTO librelogin VALUES ('Libre', 'Libre', '" + bcrypt("libre-pass")
                        + "', '5.6.7.8', 1, 1700000000)");
        try (var target = target()) {
            var result = new VoidAuthLegacyImport(target, storage, CLOCK).run(
                    VoidAuthLegacyImport.Source.LIBRELOGIN, file);
            assertEquals(1, result.accountsImported());
            assertTrue(target.findByName("Libre").isPresent());
        }
    }

    @Test void importsAuthMeFormats() throws Exception {
        String legacyHash = sha256Hex("authme-pass");
        String authMeDefault = "$SHA$somesalt$" + sha256Hex(sha256Hex("default-pass") + "somesalt");
        String pbkdf2Hash = Base64.getEncoder().withoutPadding().encodeToString(
                new VoidAuthLegacyHashPbkdf2Helper().derive("pbkdf2-pass",
                        "0123456789abcdef".getBytes(StandardCharsets.UTF_8), 5000, 32));
        String pbkdf2Salt = Base64.getEncoder().withoutPadding()
                .encodeToString("0123456789abcdef".getBytes(StandardCharsets.UTF_8));
        Path file = fixture("authme.db",
                "CREATE TABLE authme (id INTEGER, username TEXT, realname TEXT, password TEXT, ip TEXT,"
                        + " regdate INTEGER, lastlogin INTEGER)",
                "INSERT INTO authme VALUES (1, 'ShaUser', 'ShaUser', '$SHA256$" + legacyHash + "', '9.9.9.9',"
                        + " 1700000000000, 1700000001000)",
                "INSERT INTO authme VALUES (2, 'Pbkdf2User', 'Pbkdf2User', '$pbkdf2-sha256$5000$"
                        + pbkdf2Salt + "$" + pbkdf2Hash + "', '9.9.9.9', 1700000010000, 1700000011000)",
                "INSERT INTO authme VALUES (3, 'PlainUser', 'PlainUser', 'plain-pass', '9.9.9.9',"
                        + " 1700000020000, 1700000021000)",
                "INSERT INTO authme VALUES (4, 'DefaultUser', 'DefaultUser', '" + authMeDefault
                        + "', '9.9.9.9', 1700000020000, 1700000021000)");
        try (var target = target()) {
            var result = new VoidAuthLegacyImport(target, storage, CLOCK).run(
                    VoidAuthLegacyImport.Source.AUTHME, file);
            // the unrecognized "plain-pass" value is quarantined, never turned into a password
            assertEquals(3, result.accountsImported());
            assertEquals(1, result.rowsSkipped());
            assertTrue(result.details().stream().anyMatch(d -> d.contains("unsupported password format")));
            assertTrue(target.findByName("PlainUser").isEmpty());
            String defaultHash = target.findByName("DefaultUser").orElseThrow().passwordHash();
            assertTrue(VoidAuthLegacyHash.verifyWith("default-pass".toCharArray(), defaultHash, storage));
            assertFalse(VoidAuthLegacyHash.verifyWith(authMeDefault.toCharArray(), defaultHash, storage));
            assertTrue(VoidAuthLegacyHash.verifyWith("authme-pass".toCharArray(),
                    target.findByName("ShaUser").orElseThrow().passwordHash(), storage));
            assertTrue(VoidAuthLegacyHash.verifyWith("pbkdf2-pass".toCharArray(),
                    target.findByName("Pbkdf2User").orElseThrow().passwordHash(), storage));
            assertEquals(1700000000000L, target.findByName("ShaUser").orElseThrow().createdAt());
        }
    }

    @Test void importsNLoginPremiumAndOffline() throws Exception {
        UUID mojangId = UUID.randomUUID();
        UUID offlineAccountId = UUID.randomUUID();
        Path file = fixture("nlogin.db",
                "CREATE TABLE nlogin (ai INTEGER, last_name TEXT, unique_id TEXT, mojang_id TEXT,"
                        + " premium INTEGER, password TEXT, last_ip TEXT, last_seen TEXT, creation_date TEXT)",
                "INSERT INTO nlogin VALUES (1, 'PremiumGuy', '" + UUID.randomUUID() + "', '" + mojangId
                        + "', 1, '" + bcrypt("premium-pass") + "', '1.1.1.1',"
                        + " '2025-06-01 10:00:00', '2025-06-01 10:00:00')",
                "INSERT INTO nlogin VALUES (2, 'OfflineGuy', '" + offlineAccountId + "', NULL, 0, '"
                        + bcrypt("offline-pass") + "', '1.1.1.2', '2025-06-02 10:00:00', '2025-06-02 10:00:00')");
        try (var target = target()) {
            var result = new VoidAuthLegacyImport(target, storage, CLOCK).run(
                    VoidAuthLegacyImport.Source.NLOGIN, file);
            assertEquals(2, result.accountsImported());
            // the premium account is keyed by the Mojang UUID and linked as a premium identity
            var premium = target.find(mojangId).orElseThrow();
            assertEquals("PremiumGuy", premium.name());
            assertTrue(target.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, mojangId).isPresent());
            var offline = target.findByName("OfflineGuy").orElseThrow();
            assertEquals(offlineAccountId, offline.uuid());
            assertTrue(target.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE,
                    VoidAuthLegacyImport.offlineUuid("OfflineGuy")).filter(offlineAccountId::equals).isPresent());
            assertTrue(VoidAuthLegacyHash.verifyWith("offline-pass".toCharArray(), offline.passwordHash(), storage));
            assertFalse(VoidAuthLegacyHash.verifyWith("wrong-password".toCharArray(), offline.passwordHash(), storage));
        }
    }

    @Test void rejectsUnknownNLoginHashBeforeImportingAnyAccount() throws Exception {
        Path file = fixture("nlogin-unknown.db",
                "CREATE TABLE nlogin (last_name TEXT, unique_id TEXT, mojang_id TEXT, premium INTEGER, password TEXT)",
                "INSERT INTO nlogin VALUES ('GoodUser', '" + UUID.randomUUID() + "', NULL, 0, '"
                        + bcrypt("test-password") + "')",
                "INSERT INTO nlogin VALUES ('BadUser', '" + UUID.randomUUID()
                        + "', NULL, 0, '$unknown$not-a-supported-hash')");
        try (var target = target()) {
            var importer = new VoidAuthLegacyImport(target, storage, CLOCK);
            var error = assertThrows(VoidAuthLegacyImport.ImportConflictException.class,
                    () -> importer.run(VoidAuthLegacyImport.Source.NLOGIN, file));
            assertTrue(error.getMessage().contains("Unsupported nLogin password format"));
            assertTrue(target.findByName("GoodUser").isEmpty());
            assertTrue(target.findByName("BadUser").isEmpty());
        }
    }

    @Test void importsFastLoginAsUnregisteredPremium() throws Exception {
        UUID premiumUuid = UUID.randomUUID();
        Path file = fixture("FastLogin.db",
                "CREATE TABLE premium (UUID TEXT, Name TEXT, LastLogin INTEGER)",
                "INSERT INTO premium VALUES ('" + premiumUuid + "', 'FastGuy', 1700000000)");
        try (var target = target()) {
            var result = new VoidAuthLegacyImport(target, storage, CLOCK).run(
                    VoidAuthLegacyImport.Source.FASTLOGIN, file);
            assertEquals(1, result.accountsImported());
            var account = target.find(premiumUuid).orElseThrow();
            assertEquals("FastGuy", account.name());
            assertEquals(VoidAuthAccountStore.UNREGISTERED_HASH, account.passwordHash());
            assertTrue(target.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premiumUuid).isPresent());
        }
    }

    @Test void voidauthSnapshotRoundTrip() throws Exception {
        UUID account = UUID.randomUUID();
        Path snapshot = directory.resolve("voidauth.json");
        var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
        try (var source = VoidAuthAccountStore.sqlite(directory.resolve("source.db"), 1)) {
            var auth = new VoidAuthAuthService(source, passwords, CLOCK);
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.register(account, "RoundTrip", "round-pass".toCharArray(), "round-pass".toCharArray()));
            Files.writeString(snapshot, new VoidAuthAccountExporter(CLOCK).exportToJson(source));
        }
        try (var target = target()) {
            var result = new VoidAuthLegacyImport(target, storage, CLOCK).run(
                    VoidAuthLegacyImport.Source.VOIDAUTH, snapshot);
            assertEquals(1, result.accountsImported());
            assertTrue(VoidAuthLegacyHash.verifyWith("round-pass".toCharArray(),
                    target.find(account).orElseThrow().passwordHash(), storage));
        }
    }

    @Test void collisionKeepsTheExistingAccountAndImportsTheRest() throws Exception {
        UUID existing = VoidAuthLegacyImport.offlineUuid("Steve");
        Path file = fixture("conflict.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT)",
                "INSERT INTO openlogin VALUES ('Steve', 'Steve', '" + bcrypt("steve-pass") + "')",
                "INSERT INTO openlogin VALUES ('Alex', 'Alex', '" + sha256Hex("alex-pass") + "')");
        try (var target = target()) {
            assertTrue(target.insert(new VoidAuthAccount(existing, "Steve",
                    VoidAuthLegacyHash.tag(VoidAuthLegacyHash.Scheme.SHA256, sha256Hex("already-here")), 1L),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, existing));
            var result = new VoidAuthLegacyImport(target, storage, CLOCK).run(
                    VoidAuthLegacyImport.Source.OPENLOGIN, file);
            // the known account keeps its own credential, the new one is imported
            assertEquals(1, result.accountsImported());
            assertEquals(1, result.rowsSkipped());
            assertEquals(1, result.accountsKept());
            assertTrue(target.findByName("Alex").isPresent());
            assertEquals(VoidAuthLegacyHash.tag(VoidAuthLegacyHash.Scheme.SHA256, sha256Hex("already-here")),
                    target.find(existing).orElseThrow().passwordHash());
        }
    }

    @Test void importedAccountsWorkTogetherWithAccountsRegisteredBeforeTheImport() throws Exception {
        UUID steveAccount = VoidAuthLegacyImport.offlineUuid("Steve");
        UUID alexAccount = UUID.randomUUID();
        UUID ninaAccount = UUID.randomUUID();
        Path file = fixture("mixed.db",
                "CREATE TABLE nlogin (ai INTEGER, last_name TEXT, unique_id TEXT, mojang_id TEXT,"
                        + " premium INTEGER, password TEXT, last_ip TEXT, last_seen TEXT, creation_date TEXT)",
                "INSERT INTO nlogin VALUES (1, 'Steve', '" + UUID.randomUUID() + "', NULL, 0, '"
                        + bcrypt("nlogin-steve-pass") + "', '1.1.1.1', '2025-06-01 10:00:00', '2025-06-01 10:00:00')",
                "INSERT INTO nlogin VALUES (2, 'Alex', '" + alexAccount + "', NULL, 0, '"
                        + bcrypt("nlogin-alex-pass") + "', '1.1.1.2', '2025-06-02 10:00:00', '2025-06-02 10:00:00')",
                "INSERT INTO nlogin VALUES (3, 'Nina', '" + ninaAccount + "', NULL, 0, '"
                        + bcrypt("nlogin-nina-pass") + "', '1.1.1.3', '2025-06-03 10:00:00', '2025-06-03 10:00:00')");
        try (var target = target()) {
            var auth = new VoidAuthAuthService(target, storage, CLOCK);
            // Steve registered in VoidAuth before the import and keeps his own password
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.register(steveAccount, "Steve", "voidauth-steve-pass".toCharArray(),
                            "voidauth-steve-pass".toCharArray()));
            String steveHashBefore = target.find(steveAccount).orElseThrow().passwordHash();

            var result = new VoidAuthLegacyImport(target, storage, CLOCK).run(
                    VoidAuthLegacyImport.Source.NLOGIN, file);
            assertEquals(2, result.accountsImported());
            assertEquals(1, result.rowsSkipped());
            assertEquals(1, result.accountsKept());

            // the account registered before the import was not replaced
            assertEquals(steveHashBefore, target.find(steveAccount).orElseThrow().passwordHash());
            // and both kinds of account authenticate with their own password
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.login(steveAccount, "voidauth-steve-pass".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.INVALID_PASSWORD,
                    auth.login(steveAccount, "nlogin-steve-pass".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.login(alexAccount, "nlogin-alex-pass".toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.login(ninaAccount, "nlogin-nina-pass".toCharArray()));
            // the imported legacy hashes were upgraded to Argon2id by the first login
            assertTrue(VoidAuthLegacyHash.detect(target.find(alexAccount).orElseThrow().passwordHash())
                    == VoidAuthLegacyHash.Scheme.ARGON2ID);
        }
    }

    @Test void rollbackRemovesOnlyWhatImportCreated() throws Exception {
        String tooLongTag = VoidAuthLegacyHash.tag(VoidAuthLegacyHash.Scheme.PBKDF2_SHA256,
                "$pbkdf2-sha256$1000$AAAA$" + "A".repeat(300)); // exceeds the 256-char hash column
        Path file = fixture("midfail.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT)",
                "INSERT INTO openlogin VALUES ('Alice', 'Alice', '" + sha256Hex("alice-pass") + "')",
                "INSERT INTO openlogin VALUES ('Mallory', 'Mallory', '" + tooLongTag + "')");
        // H2 enforces the VARCHAR(256) hash column, so the second insert really fails mid-import
        try (var target = new VoidAuthAccountStore(
                "jdbc:h2:" + directory.resolve("midfail-target"), "sa", "", 1)) {
            UUID keeper = VoidAuthLegacyImport.offlineUuid("Keeper");
            assertTrue(target.insert(new VoidAuthAccount(keeper, "Keeper", "!unregistered", 1L),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, keeper));
            assertThrows(Exception.class, () -> new VoidAuthLegacyImport(target, storage, CLOCK).run(
                    VoidAuthLegacyImport.Source.OPENLOGIN, file));
            // the account created before the failure was rolled back; the pre-existing one stays
            assertTrue(target.findByName("Alice").isEmpty());
            assertTrue(target.findByName("Mallory").isEmpty());
            assertTrue(target.find(keeper).isPresent());
        }
    }

    @Test void invalidSourceFileRejected() throws Exception {
        Path missing = directory.resolve("nope.db");
        try (var target = target()) {
            assertThrows(VoidAuthLegacyImport.InvalidSourceException.class,
                    () -> new VoidAuthLegacyImport(target, storage, CLOCK).run(
                            VoidAuthLegacyImport.Source.OPENLOGIN, missing));
            assertThrows(IllegalArgumentException.class,
                    () -> VoidAuthLegacyImport.Source.parse("bogus"));
        }
    }

    @Test void legacyVerifyThenUpgradeThroughStore() throws Exception {
        UUID account = VoidAuthLegacyImport.offlineUuid("Upgrader");
        String legacy = VoidAuthLegacyHash.tag(VoidAuthLegacyHash.Scheme.SHA256, sha256Hex("upgrade-pass"));
        try (var target = target()) {
            assertTrue(target.insert(new VoidAuthAccount(account, "Upgrader", legacy, 1L),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, account));
            var auth = new VoidAuthAuthService(target, storage, CLOCK);
            // first login verifies the legacy hash and transparently upgrades it to Argon2id
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.login(account, "upgrade-pass".toCharArray()));
            String upgraded = target.find(account).orElseThrow().passwordHash();
            assertNotEquals(legacy, upgraded);
            assertTrue(VoidAuthLegacyHash.detect(upgraded) == VoidAuthLegacyHash.Scheme.ARGON2ID);
            assertTrue(VoidAuthLegacyHash.verifyWith("upgrade-pass".toCharArray(), upgraded, storage));
            assertFalse(VoidAuthLegacyHash.needsRehash(upgraded, storage));
        }
    }

    /** Minimal PBKDF2-SHA256 helper used to build a real AuthMe-style hash for the fixture. */
    private static final class VoidAuthLegacyHashPbkdf2Helper {
        byte[] derive(String password, byte[] salt, int iterations, int bytes) {
            var generator = new org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator(
                    new org.bouncycastle.crypto.digests.SHA256Digest());
            generator.init(password.getBytes(StandardCharsets.UTF_8), salt, iterations);
            return ((org.bouncycastle.crypto.params.KeyParameter)
                    generator.generateDerivedMacParameters(bytes * 8)).getKey();
        }
    }
}
