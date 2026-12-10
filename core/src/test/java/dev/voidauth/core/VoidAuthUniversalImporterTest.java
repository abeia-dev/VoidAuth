package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * End-to-end tests of the universal importer against real SQLite source files: dry-run never
 * writes, apply is one atomic transaction, unknown credentials are quarantined (never turned into
 * passwords), conflicts never overwrite the target, and imported hashes verify and upgrade to
 * Argon2id at first login.
 */
final class VoidAuthUniversalImporterTest {

    @TempDir Path directory;

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-02T12:00:00Z"), ZoneOffset.UTC);
    private final VoidAuthPasswordStorage storage = new VoidAuthPasswordStorage(8192, 1, 1);

    private VoidAuthAccountStore target() throws Exception {
        return VoidAuthAccountStore.sqlite(directory.resolve("target-" + UUID.randomUUID() + ".db"), 1);
    }

    private Path fixture(String name, String ddl, String... inserts) throws Exception {
        Path file = directory.resolve(name);
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
                Statement statement = connection.createStatement()) {
            statement.execute(ddl);
            for (String insert : inserts) statement.execute(insert);
        }
        return file;
    }

    private VoidAuthUniversalImporter importer(VoidAuthAccountStore target) {
        return new VoidAuthUniversalImporter(target, storage, CLOCK);
    }

    private static String bcrypt(String password) {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return OpenBSDBCrypt.generate(password.toCharArray(), salt, 4);
    }

    private static String sha256Hex(String value) throws Exception {
        return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8)));
    }

    @Test void dryRunRunsTheFullPipelineWithoutWriting() throws Exception {
        Path file = fixture("authme.db",
                "CREATE TABLE authme (username TEXT, realname TEXT, password TEXT, regdate INTEGER)",
                "INSERT INTO authme VALUES ('ShaUser','ShaUser','$SHA256$" + sha256Hex("sha-pass") + "',1700000000000)",
                "INSERT INTO authme VALUES ('BcryptUser','BcryptUser','" + bcrypt("bc-pass") + "',1700000001000)",
                "INSERT INTO authme VALUES ('UnknownUser','UnknownUser','totally-unknown-value',1700000002000)",
                "INSERT INTO authme VALUES ('NoPass','NoPass',NULL,1700000003000)");
        try (var target = target(); var connector = new VoidAuthSqliteConnector(file)) {
            var report = importer(target).dryRun(connector, VoidAuthImportProfiles.authme());
            assertTrue(report.dryRun());
            assertEquals("authme", report.profileId());
            assertEquals(1, report.profileVersion());
            assertEquals("sqlite", report.protocol());
            assertEquals("authme.db", report.sourceLabel());
            assertEquals(4, report.rowsRead());
            assertEquals(2, report.accountsReady());
            assertEquals(0, report.accountsImported());
            assertEquals(0, report.conflictsSkipped());
            assertEquals(2, report.quarantined());
            assertEquals(1, report.quarantineReasons().get("UNKNOWN_CREDENTIAL_FORMAT"));
            assertEquals(1, report.quarantineReasons().get("MISSING_CREDENTIAL"));
            // dry-run wrote nothing
            assertTrue(target.findByName("ShaUser").isEmpty());
            assertTrue(target.findByName("BcryptUser").isEmpty());
        }
    }

    @Test void applyImportsAtomicallyAndStoredHashesVerify() throws Exception {
        Path file = fixture("openlogin.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT, regdate INTEGER)",
                "INSERT INTO openlogin VALUES ('Steve','Steve','" + bcrypt("steve-pass") + "',1700000000)",
                "INSERT INTO openlogin VALUES ('Alex','Alex','" + sha256Hex("alex-pass") + "',1700000001)");
        try (var target = target(); var connector = new VoidAuthSqliteConnector(file)) {
            var report = importer(target).apply(connector, VoidAuthImportProfiles.openlogin());
            assertFalse(report.dryRun());
            assertTrue(report.atomic());
            assertEquals(2, report.accountsReady());
            assertEquals(2, report.accountsImported());
            assertEquals(0, report.quarantined());

            var steve = target.findByName("Steve").orElseThrow();
            assertEquals(VoidAuthLegacyImport.offlineUuid("Steve"), steve.uuid());
            assertTrue(steve.passwordHash().startsWith("{BCRYPT}$2"));
            assertTrue(VoidAuthLegacyHash.verifyWith("steve-pass".toCharArray(), steve.passwordHash(), storage));
            assertFalse(VoidAuthLegacyHash.verifyWith("wrong".toCharArray(), steve.passwordHash(), storage));
            assertEquals(1700000000000L, steve.createdAt()); // seconds normalized to millis
            assertTrue(target.resolveIdentity("JAVA_OFFLINE", VoidAuthLegacyImport.offlineUuid("Steve")).isPresent());

            var alex = target.findByName("Alex").orElseThrow();
            assertEquals("{SHA256}" + sha256Hex("alex-pass"), alex.passwordHash());
            assertTrue(VoidAuthLegacyHash.verifyWith("alex-pass".toCharArray(), alex.passwordHash(), storage));
        }
    }

    @Test void unknownCredentialIsQuarantinedNeverAPasswordAndNeverLeaked() throws Exception {
        Path file = fixture("unknown.db",
                "CREATE TABLE authme (realname TEXT, password TEXT)",
                "INSERT INTO authme VALUES ('UnknownUser','secretmarker123')");
        try (var target = target(); var connector = new VoidAuthSqliteConnector(file)) {
            var report = importer(target).apply(connector, VoidAuthImportProfiles.authme());
            assertEquals(0, report.accountsImported());
            assertEquals(1, report.quarantined());
            assertEquals(1, report.quarantineReasons().get("UNKNOWN_CREDENTIAL_FORMAT"));
            assertTrue(target.findByName("UnknownUser").isEmpty());
            // the report must not contain the credential material
            assertFalse(report.toRedactedString().contains("secretmarker123"));
        }
    }

    @Test void plaintextOnlyWithExplicitProfileOptIn() throws Exception {
        Path file = fixture("plainsrc.db",
                "CREATE TABLE accounts (name TEXT, password TEXT, created INTEGER)",
                "INSERT INTO accounts VALUES ('PlainUser','plain-secret',1700000000)");
        VoidAuthImportProfile optIn = new VoidAuthImportProfile("plainsrc", 1, "accounts",
                List.of("name"), List.of("password"), null, null, Map.of(), Map.of(),
                List.of(), List.of(), null, null, List.of("created"), true, false, 1000);
        try (var target = target(); var connector = new VoidAuthSqliteConnector(file)) {
            var report = importer(target).apply(connector, optIn);
            assertEquals(1, report.accountsImported());
            var account = target.findByName("PlainUser").orElseThrow();
            // hashed immediately with Argon2id; plaintext never persisted
            assertTrue(account.passwordHash().startsWith("$argon2id$"));
            assertFalse(account.passwordHash().contains("plain-secret"));
            assertTrue(VoidAuthLegacyHash.verifyWith("plain-secret".toCharArray(), account.passwordHash(), storage));
        }
        // the same source without the opt-in quarantines the row instead
        VoidAuthImportProfile strict = new VoidAuthImportProfile("plainsrc", 1, "accounts",
                List.of("name"), List.of("password"), null, null, Map.of(), Map.of(),
                List.of(), List.of(), null, null, List.of("created"), false, false, 1000);
        try (var target = target(); var connector = new VoidAuthSqliteConnector(file)) {
            var report = importer(target).apply(connector, strict);
            assertEquals(0, report.accountsImported());
            assertEquals(1, report.quarantineReasons().get("UNKNOWN_CREDENTIAL_FORMAT"));
            assertTrue(target.findByName("PlainUser").isEmpty());
        }
    }

    @Test void missingCredentialOnlyUnregisteredWithOptIn() throws Exception {
        UUID premium = UUID.randomUUID();
        Path fastlogin = fixture("FastLogin.db",
                "CREATE TABLE premium (UUID TEXT, Name TEXT, LastLogin INTEGER)",
                "INSERT INTO premium VALUES ('" + premium + "', 'FastGuy', 1700000000)");
        try (var target = target(); var connector = new VoidAuthSqliteConnector(fastlogin)) {
            var report = importer(target).apply(connector, VoidAuthImportProfiles.fastlogin());
            assertEquals(1, report.accountsImported());
            var account = target.find(premium).orElseThrow();
            assertEquals("FastGuy", account.name());
            assertEquals(VoidAuthAccountStore.UNREGISTERED_HASH, account.passwordHash());
            assertTrue(target.resolveIdentity("JAVA_PREMIUM", premium).isPresent());
        }
        // a NULL password in a hash-carrying source is quarantined, never registrable
        Path nullpass = fixture("openlogin-null.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT)",
                "INSERT INTO openlogin VALUES ('NoPass','NoPass',NULL)");
        try (var target = target(); var connector = new VoidAuthSqliteConnector(nullpass)) {
            var report = importer(target).apply(connector, VoidAuthImportProfiles.openlogin());
            assertEquals(0, report.accountsImported());
            assertEquals(1, report.quarantineReasons().get("MISSING_CREDENTIAL"));
            assertTrue(target.findByName("NoPass").isEmpty());
        }
    }

    @Test void conflictsSkipAndPreserveTheExistingAccount() throws Exception {
        UUID steve = VoidAuthLegacyImport.offlineUuid("Steve");
        Path file = fixture("conflict.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT)",
                "INSERT INTO openlogin VALUES ('Steve','Steve','" + bcrypt("attacker-pass") + "')",
                "INSERT INTO openlogin VALUES ('Alex','Alex','" + sha256Hex("alex-pass") + "')");
        try (var target = target()) {
            String existing = VoidAuthLegacyHash.tag(VoidAuthLegacyHash.Scheme.SHA256, sha256Hex("real-steve-pass"));
            assertTrue(target.insert(new VoidAuthAccount(steve, "Steve", existing, 1L),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, steve));
            try (var connector = new VoidAuthSqliteConnector(file)) {
                var report = importer(target).apply(connector, VoidAuthImportProfiles.openlogin());
                assertEquals(1, report.accountsImported());
                assertEquals(1, report.conflictsSkipped());
                assertTrue(report.conflictDetails().stream().anyMatch(d -> d.contains("Steve")));
                // the target account keeps its own credential; the source row never overwrites it
                assertEquals(existing, target.find(steve).orElseThrow().passwordHash());
                assertTrue(VoidAuthLegacyHash.verifyWith("real-steve-pass".toCharArray(), existing, storage));
                assertFalse(VoidAuthLegacyHash.verifyWith("attacker-pass".toCharArray(), existing, storage));
                assertTrue(target.findByName("Alex").isPresent());
            }
        }
    }

    @Test void duplicateRowsInsideTheSourceAreQuarantined() throws Exception {
        Path file = fixture("dupes.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT)",
                "INSERT INTO openlogin VALUES ('Dup','Dup','" + sha256Hex("first-pass") + "')",
                "INSERT INTO openlogin VALUES ('Dup','Dup','" + sha256Hex("second-pass") + "')");
        try (var target = target(); var connector = new VoidAuthSqliteConnector(file)) {
            var report = importer(target).apply(connector, VoidAuthImportProfiles.openlogin());
            assertEquals(1, report.accountsImported());
            assertEquals(1, report.quarantined());
            assertEquals(1, report.quarantineReasons().get("DUPLICATE_IN_SOURCE"));
            // the first row wins
            assertTrue(VoidAuthLegacyHash.verifyWith("first-pass".toCharArray(),
                    target.findByName("Dup").orElseThrow().passwordHash(), storage));
        }
    }

    @Test void invalidNamesAreQuarantined() throws Exception {
        Path file = fixture("badnames.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT)",
                "INSERT INTO openlogin VALUES ('ab','ab','" + sha256Hex("x-pass") + "')",
                "INSERT INTO openlogin VALUES ('bad name!','bad name!','" + sha256Hex("y-pass") + "')",
                "INSERT INTO openlogin VALUES ('Good','Good','" + sha256Hex("good-pass") + "')");
        try (var target = target(); var connector = new VoidAuthSqliteConnector(file)) {
            var report = importer(target).apply(connector, VoidAuthImportProfiles.openlogin());
            assertEquals(1, report.accountsImported());
            assertEquals(2, report.quarantined());
            assertEquals(2, report.quarantineReasons().get("INVALID_NAME"));
            assertTrue(target.findByName("Good").isPresent());
        }
    }

    @Test void atomicApplyIsAllOrNothingOnMidBatchFailure() throws Exception {
        Path file = fixture("atomic.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT)",
                "INSERT INTO openlogin VALUES ('Alice','Alice','" + sha256Hex("alice-pass") + "')",
                "INSERT INTO openlogin VALUES ('Mallory','Mallory','" + sha256Hex("mallory-pass") + "')");
        String h2 = "jdbc:h2:" + directory.resolve("atomic-target");
        try (var target = new VoidAuthAccountStore(h2, "sa", "", 1)) {
            UUID keeper = VoidAuthLegacyImport.offlineUuid("Keeper");
            assertTrue(target.insert(new VoidAuthAccount(keeper, "Keeper", "!unregistered", 1L),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, keeper));
            // deterministic mid-batch failure: the accounts table rejects the name 'Mallory'
            try (Connection c = DriverManager.getConnection(h2, "sa", ""); Statement st = c.createStatement()) {
                st.execute("ALTER TABLE accounts ADD CONSTRAINT refuse_mallory CHECK (name <> 'Mallory')");
            }
            try (var connector = new VoidAuthSqliteConnector(file)) {
                assertThrows(Exception.class,
                        () -> importer(target).apply(connector, VoidAuthImportProfiles.openlogin()));
            }
            // one transaction for the whole batch: Alice was rolled back together with Mallory
            assertTrue(target.findByName("Alice").isEmpty());
            assertTrue(target.findByName("Mallory").isEmpty());
            assertTrue(target.find(keeper).isPresent());
        }
    }

    @Test void nonAtomicFallbackCompensatesOnFailureAndIsReportedNonAtomic() throws Exception {
        Path ok = fixture("ok.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT)",
                "INSERT INTO openlogin VALUES ('Steve','Steve','" + sha256Hex("steve-pass") + "')",
                "INSERT INTO openlogin VALUES ('Alex','Alex','" + sha256Hex("alex-pass") + "')");
        try (var target = target(); var connector = new VoidAuthSqliteConnector(ok)) {
            var report = importer(target).applyNonAtomic(connector, VoidAuthImportProfiles.openlogin());
            assertFalse(report.atomic());
            assertEquals(2, report.accountsImported());
        }
        Path failing = fixture("failing.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT)",
                "INSERT INTO openlogin VALUES ('Alice','Alice','" + sha256Hex("alice-pass") + "')",
                "INSERT INTO openlogin VALUES ('Mallory','Mallory','" + sha256Hex("mallory-pass") + "')");
        String h2 = "jdbc:h2:" + directory.resolve("nonatomic-target");
        try (var target = new VoidAuthAccountStore(h2, "sa", "", 1)) {
            try (Connection c = DriverManager.getConnection(h2, "sa", ""); Statement st = c.createStatement()) {
                st.execute("ALTER TABLE accounts ADD CONSTRAINT refuse_mallory CHECK (name <> 'Mallory')");
            }
            try (var connector = new VoidAuthSqliteConnector(failing)) {
                assertThrows(Exception.class,
                        () -> importer(target).applyNonAtomic(connector, VoidAuthImportProfiles.openlogin()));
            }
            // compensating rollback removed what the fallback had already written
            assertTrue(target.findByName("Alice").isEmpty());
        }
    }

    @Test void rowCapAndMissingTableFailClosed() throws Exception {
        Path file = fixture("three.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT)",
                "INSERT INTO openlogin VALUES ('A1','A1','" + sha256Hex("p1") + "')",
                "INSERT INTO openlogin VALUES ('A2','A2','" + sha256Hex("p2") + "')",
                "INSERT INTO openlogin VALUES ('A3','A3','" + sha256Hex("p3") + "')");
        VoidAuthImportProfile capped = new VoidAuthImportProfile("capped", 1, "openlogin",
                List.of("realname", "name"), List.of("password"), null, null, Map.of(), Map.of(),
                List.of(), List.of(), null, null, List.of(), false, false, 2);
        try (var target = target(); var connector = new VoidAuthSqliteConnector(file)) {
            assertThrows(VoidAuthImportSourceException.class,
                    () -> importer(target).dryRun(connector, capped));
            assertThrows(VoidAuthImportSourceException.class,
                    () -> importer(target).dryRun(connector, VoidAuthImportProfiles.openlogin().withTable("nope")));
            assertTrue(target.findByName("A1").isEmpty());
        }
    }

    @Test void algorithmColumnDrivesFormatMapping() throws Exception {
        UUID premiumUuid = UUID.randomUUID();
        String authmeSha = "$SHA$somesalt$" + sha256Hex(sha256Hex("ls-pass") + "somesalt");
        Path libre = fixture("libre.db",
                "CREATE TABLE librepremium_data (last_nickname TEXT, hashed_password TEXT, salt TEXT,"
                        + " algo TEXT, uuid TEXT, premium_uuid TEXT, regdate INTEGER)",
                "INSERT INTO librepremium_data VALUES ('LibreBc','" + bcrypt("libre-pass")
                        + "','','BCrypt-2A','" + UUID.randomUUID() + "','" + premiumUuid + "',1700000000)",
                "INSERT INTO librepremium_data VALUES ('LibreUnknown','zzz','','WHIRLPOOL',NULL,NULL,1700000001)",
                "INSERT INTO librepremium_data VALUES ('LibreSalted','" + sha256Hex("salted-pass")
                        + "','abc','SHA-256',NULL,NULL,1700000002)");
        try (var target = target(); var connector = new VoidAuthSqliteConnector(libre)) {
            var report = importer(target).apply(connector, VoidAuthImportProfiles.librelogin());
            assertEquals(1, report.accountsImported());
            assertEquals(2, report.quarantined());
            assertEquals(1, report.quarantineReasons().get("UNKNOWN_ALGORITHM:WHIRLPOOL"));
            assertEquals(1, report.quarantineReasons().get("AMBIGUOUS_SALT"));
            var account = target.find(premiumUuid).orElseThrow();
            assertEquals("LibreBc", account.name());
            assertTrue(account.passwordHash().startsWith("{BCRYPT}$2"));
            assertTrue(VoidAuthLegacyHash.verifyWith("libre-pass".toCharArray(), account.passwordHash(), storage));
            assertTrue(target.resolveIdentity("JAVA_PREMIUM", premiumUuid).isPresent());
        }

        Path ls = fixture("ls.db",
                "CREATE TABLE ls_players (last_name TEXT, password TEXT, hashing_algorithm INTEGER,"
                        + " unique_user_id TEXT, registration_date INTEGER)",
                "INSERT INTO ls_players VALUES ('LsBc','" + bcrypt("ls-bc-pass") + "',7,'"
                        + UUID.randomUUID() + "',1700000000)",
                "INSERT INTO ls_players VALUES ('LsSha','" + authmeSha + "',30,'" + UUID.randomUUID()
                        + "',1700000001)",
                "INSERT INTO ls_players VALUES ('LsBad','zzz',11,'" + UUID.randomUUID() + "',1700000002)");
        try (var target = target(); var connector = new VoidAuthSqliteConnector(ls)) {
            var report = importer(target).apply(connector, VoidAuthImportProfiles.loginsecurity());
            assertEquals(2, report.accountsImported());
            assertEquals(1, report.quarantined());
            assertEquals(1, report.quarantineReasons().get("UNSUPPORTED_ALGORITHM:11"));
            assertTrue(VoidAuthLegacyHash.verifyWith("ls-bc-pass".toCharArray(),
                    target.findByName("LsBc").orElseThrow().passwordHash(), storage));
            assertTrue(VoidAuthLegacyHash.verifyWith("ls-pass".toCharArray(),
                    target.findByName("LsSha").orElseThrow().passwordHash(), storage));
        }
    }

    @Test void premiumFlagAndUuidBecomeTypedIdentities() throws Exception {
        UUID mojang = UUID.randomUUID();
        UUID offlineId = UUID.randomUUID();
        Path file = fixture("nlogin.db",
                "CREATE TABLE nlogin (last_name TEXT, unique_id TEXT, mojang_id TEXT, premium INTEGER,"
                        + " password TEXT, creation_date TEXT)",
                "INSERT INTO nlogin VALUES ('PremiumGuy','" + UUID.randomUUID() + "','" + mojang
                        + "',1,'" + bcrypt("premium-pass") + "','2025-06-01 10:00:00')",
                "INSERT INTO nlogin VALUES ('OfflineGuy','" + offlineId + "',NULL,0,'"
                        + bcrypt("offline-pass") + "','2025-06-02 10:00:00')");
        try (var target = target(); var connector = new VoidAuthSqliteConnector(file)) {
            var report = importer(target).apply(connector, VoidAuthImportProfiles.nlogin());
            assertEquals(2, report.accountsImported());
            var premium = target.find(mojang).orElseThrow();
            assertEquals("PremiumGuy", premium.name());
            assertTrue(target.resolveIdentity("JAVA_PREMIUM", mojang).isPresent());
            assertTrue(VoidAuthLegacyHash.verifyWith("premium-pass".toCharArray(), premium.passwordHash(), storage));
            var offline = target.findByName("OfflineGuy").orElseThrow();
            assertEquals(offlineId, offline.uuid());
            assertTrue(target.resolveIdentity("JAVA_OFFLINE", VoidAuthLegacyImport.offlineUuid("OfflineGuy"))
                    .filter(offlineId::equals).isPresent());
            assertTrue(VoidAuthLegacyHash.verifyWith("offline-pass".toCharArray(), offline.passwordHash(), storage));
        }
    }

    @Test void importedAccountsVerifyAndUpgradeToArgon2idOnFirstLogin() throws Exception {
        Path file = fixture("upgrade.db",
                "CREATE TABLE openlogin (name TEXT, realname TEXT, password TEXT)",
                "INSERT INTO openlogin VALUES ('Alex','Alex','" + sha256Hex("alex-pass") + "')");
        try (var target = target(); var connector = new VoidAuthSqliteConnector(file)) {
            assertEquals(1, importer(target).apply(connector, VoidAuthImportProfiles.openlogin()).accountsImported());
            UUID alex = VoidAuthLegacyImport.offlineUuid("Alex");
            String legacy = target.find(alex).orElseThrow().passwordHash();
            assertEquals(VoidAuthLegacyHash.Scheme.SHA256, VoidAuthLegacyHash.detect(legacy));
            var auth = new VoidAuthAuthService(target, storage, CLOCK);
            assertEquals(VoidAuthAuthService.Result.SUCCESS, auth.login(alex, "alex-pass".toCharArray()));
            String upgraded = target.find(alex).orElseThrow().passwordHash();
            assertEquals(VoidAuthLegacyHash.Scheme.ARGON2ID, VoidAuthLegacyHash.detect(upgraded));
            assertTrue(VoidAuthLegacyHash.verifyWith("alex-pass".toCharArray(), upgraded, storage));
            assertFalse(VoidAuthLegacyHash.needsRehash(upgraded, storage));
        }
    }
}
