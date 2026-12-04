/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthAccountExporterTest {
    @TempDir Path directory;

    private static final Clock CLOCK =
            Clock.fixed(Instant.parse("2026-12-02T12:00:00Z"), ZoneOffset.UTC);

    @Test void exportsVerifiedOriginalAccountsWithoutPassword() throws Exception {
        Path sourceFile = directory.resolve("premium-source.db");
        Path targetFile = directory.resolve("premium-target.db");
        UUID account = UUID.randomUUID();
        String json;
        try (var source = VoidAuthAccountStore.sqlite(sourceFile, 1)) {
            assertTrue(source.insert(new VoidAuthAccount(account, "OriginalUser", "!mojang-verified-only", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, account));
            json = new VoidAuthAccountExporter(CLOCK).exportToJson(source);
        }
        assertTrue(json.contains("!mojang-verified-only"));
        try (var target = VoidAuthAccountStore.sqlite(targetFile, 1)) {
            var result = new VoidAuthAccountExporter(CLOCK).importFromJson(json, target);
            assertEquals(1, result.accountsImported());
            assertEquals("!mojang-verified-only", target.find(account).orElseThrow().passwordHash());
        }
    }

    @Test void roundTripPreservesAccountsIdentitiesRecoveryAndPremiumAuto() throws Exception {
        var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
        Path sourceFile = directory.resolve("source.db");
        Path targetFile = directory.resolve("target.db");
        UUID alpha = UUID.randomUUID();
        UUID beta = UUID.randomUUID();
        UUID offlineIdentity = UUID.randomUUID();
        UUID premiumIdentity = UUID.randomUUID();
        UUID bedrockIdentity = UUID.randomUUID();
        String alphaPassword = "Alpha-secret-phrase";
        String betaPassword = "Beta-secret-phrase";
        String alphaHash = passwords.hash(alphaPassword.toCharArray());
        String betaHash = passwords.hash(betaPassword.toCharArray());
        String addressTag = "a".repeat(64);
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        var crypto = new VoidAuthRecoveryCrypto(key, new SecureRandom());
        byte[] totpSecret = VoidAuthTotp.generateSecret(new SecureRandom());
        byte[] recoveryCipher = crypto.encrypt(alpha, totpSecret);

        String json;
        try (var source = VoidAuthAccountStore.sqlite(sourceFile, 1)) {
            assertTrue(source.insert(new VoidAuthAccount(alpha, "Alpha_One", alphaHash, 1_000L),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offlineIdentity));
            assertTrue(source.bindVerifiedIdentity(alpha,
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premiumIdentity));
            assertTrue(source.bindVerifiedIdentity(alpha,
                    VoidAuthAccountStore.IdentityKind.BEDROCK, bedrockIdentity));
            assertTrue(source.saveRecovery(alpha, recoveryCipher, 42L));
            assertTrue(source.enablePremiumAuto(alpha, premiumIdentity));
            assertTrue(source.insert(new VoidAuthAccount(beta, "Beta_Two", betaHash, 2_000L),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, beta));
            assertTrue(source.rememberLastIp(alpha, addressTag));

            json = new VoidAuthAccountExporter(CLOCK).exportToJson(source);
        }

        assertTrue(json.contains(VoidAuthAccountExporter.FORMAT));
        assertTrue(json.contains(alpha.toString()));
        assertTrue(json.contains(beta.toString()));
        assertTrue(json.contains(alphaHash));
        assertTrue(json.contains(premiumIdentity.toString()));
        assertTrue(json.contains(bedrockIdentity.toString()));
        assertFalse(json.contains(alphaPassword));
        assertFalse(json.contains(betaPassword));
        assertFalse(json.contains(addressTag));
        assertFalse(json.contains("ipTag"));

        try (var target = VoidAuthAccountStore.sqlite(targetFile, 1)) {
            var exporter = new VoidAuthAccountExporter(CLOCK);
            var result = exporter.importFromJson(json, target);

            assertEquals(2, result.accountsImported());
            assertEquals(4, result.identitiesImported());
            assertEquals(1, result.recoveriesImported());
            assertEquals(1, result.premiumAutoImported());

            var restoredAlpha = target.find(alpha).orElseThrow();
            assertEquals("Alpha_One", restoredAlpha.name());
            assertEquals(alphaHash, restoredAlpha.passwordHash());
            assertEquals(1_000L, restoredAlpha.createdAt());
            var restoredBeta = target.find(beta).orElseThrow();
            assertEquals("Beta_Two", restoredBeta.name());
            assertEquals(betaHash, restoredBeta.passwordHash());
            assertEquals(2_000L, restoredBeta.createdAt());

            assertEquals(alpha, target.resolveIdentity(
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offlineIdentity).orElseThrow());
            assertEquals(alpha, target.resolveIdentity(
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premiumIdentity).orElseThrow());
            assertEquals(alpha, target.resolveIdentity(
                    VoidAuthAccountStore.IdentityKind.BEDROCK, bedrockIdentity).orElseThrow());
            assertTrue(target.premiumAutoEnabled(alpha));

            var restoredRecovery = target.recovery(alpha).orElseThrow();
            assertEquals(42L, restoredRecovery.lastCounter());
            assertArrayEquals(recoveryCipher, restoredRecovery.secretCipher());
            assertArrayEquals(totpSecret, crypto.decrypt(alpha, restoredRecovery.secretCipher()));

            var auth = new VoidAuthAuthService(target, passwords, CLOCK);
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.login(alpha, alphaPassword.toCharArray()));
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.login(beta, betaPassword.toCharArray()));
            assertEquals(2, target.list(0, 100).size());

            assertThrows(VoidAuthAccountExporter.ImportConflictException.class,
                    () -> exporter.importFromJson(json, target));
            assertEquals(2, target.list(0, 100).size());
            assertTrue(target.find(alpha).isPresent());
            assertTrue(target.premiumAutoEnabled(alpha));
        }
    }

    @Test void refusesNameCollisionWithoutDeletingExistingAccount() throws Exception {
        var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
        UUID importedUuid = UUID.randomUUID();
        String json;
        try (var source = VoidAuthAccountStore.sqlite(directory.resolve("name-source.db"), 1)) {
            assertTrue(source.insert(new VoidAuthAccount(importedUuid, "TakenName",
                    passwords.hash("Imported-secret".toCharArray()), 1L),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, importedUuid));
            json = new VoidAuthAccountExporter(CLOCK).exportToJson(source);
        }

        try (var target = VoidAuthAccountStore.sqlite(directory.resolve("name-target.db"), 1)) {
            UUID existing = UUID.randomUUID();
            assertTrue(target.insert(new VoidAuthAccount(existing, "TakenName",
                    passwords.hash("Existing-secret".toCharArray()), 2L),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, existing));

            assertThrows(VoidAuthAccountExporter.ImportConflictException.class,
                    () -> new VoidAuthAccountExporter(CLOCK).importFromJson(json, target));

            assertEquals(existing, target.findByName("takenname").orElseThrow().uuid());
            assertTrue(target.find(importedUuid).isEmpty());
            assertEquals(1, target.list(0, 100).size());
        }
    }

    @Test void refusesUuidAndIdentityCollisionsWithoutDeletingExistingData() throws Exception {
        var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
        UUID shared = UUID.randomUUID();
        UUID importedUuid = UUID.randomUUID();
        UUID premiumIdentity = UUID.randomUUID();
        String json;
        try (var source = VoidAuthAccountStore.sqlite(directory.resolve("identity-source.db"), 1)) {
            assertTrue(source.insert(new VoidAuthAccount(importedUuid, "NewAccount",
                    passwords.hash("Imported-secret".toCharArray()), 1L),
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premiumIdentity));
            json = new VoidAuthAccountExporter(CLOCK).exportToJson(source);
        }

        try (var target = VoidAuthAccountStore.sqlite(directory.resolve("identity-target.db"), 1)) {
            UUID existing = UUID.randomUUID();
            assertTrue(target.insert(new VoidAuthAccount(shared, "ExistingAccount",
                    passwords.hash("Existing-secret".toCharArray()), 2L)));
            assertTrue(target.bindVerifiedIdentity(shared,
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premiumIdentity));

            assertThrows(VoidAuthAccountExporter.ImportConflictException.class,
                    () -> new VoidAuthAccountExporter(CLOCK).importFromJson(json, target));

            assertTrue(target.find(shared).isPresent());
            assertTrue(target.find(importedUuid).isEmpty());
            assertEquals(shared, target.resolveIdentity(
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premiumIdentity).orElseThrow());
            assertEquals(1, target.list(0, 100).size());
        }
    }

    @Test void rejectsInvalidFormatAndUnknownVersionWithoutWriting() throws Exception {
        var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
        String validHash = passwords.hash("Valid-secret".toCharArray());
        String[] invalid = {
            "",
            "not json",
            "{\"format\":\"other\",\"version\":1,\"accounts\":[]}",
            "{\"format\":\"voidauth-accounts\",\"version\":2,\"accounts\":[]}",
            "{\"format\":\"voidauth-accounts\",\"version\":999,\"accounts\":[]}",
            "{\"format\":\"voidauth-accounts\",\"version\":1}",
            singleAccount("Valid_Name", "plaintext-password"),
            singleAccount("Bad Name", validHash),
            duplicateUuidAccounts(validHash)
        };

        try (var target = VoidAuthAccountStore.sqlite(directory.resolve("invalid-target.db"), 1)) {
            var exporter = new VoidAuthAccountExporter(CLOCK);
            for (String json : invalid) {
                assertThrows(VoidAuthAccountExporter.InvalidFormatException.class,
                        () -> exporter.importFromJson(json, target),
                        "accepted an invalid snapshot");
            }
            assertEquals(0, target.list(0, 100).size());
        }
    }

    @Test void refusesToExportAPlaintextValueStoredInThePasswordColumn() throws Exception {
        String plaintext = "this-is-not-a-password-hash";
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("plaintext-source.db"), 1)) {
            assertTrue(store.insert(new VoidAuthAccount(UUID.randomUUID(), "Plain_User", plaintext, 1L)));
            assertThrows(IOException.class,
                    () -> new VoidAuthAccountExporter(CLOCK).exportToJson(store));
        }
    }

    @Test void rejectsRecoveryAndPremiumAutoDataThatCannotBePreserved() throws Exception {
        var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
        String hash = passwords.hash("Valid-secret".toCharArray());
        String badRecovery = "{\"format\":\"voidauth-accounts\",\"version\":1,\"accounts\":[{"
                + "\"uuid\":\"" + UUID.randomUUID() + "\",\"name\":\"Recovery_User\","
                + "\"passwordHash\":\"" + hash + "\",\"createdAt\":1,"
                + "\"recovery\":{\"secretCipher\":\"AAAA\",\"lastCounter\":0}}]}";
        String autoWithoutPremium = "{\"format\":\"voidauth-accounts\",\"version\":1,\"accounts\":[{"
                + "\"uuid\":\"" + UUID.randomUUID() + "\",\"name\":\"Auto_User\","
                + "\"passwordHash\":\"" + hash + "\",\"createdAt\":1,\"premiumAuto\":true}]}";

        try (var target = VoidAuthAccountStore.sqlite(directory.resolve("recovery-target.db"), 1)) {
            var exporter = new VoidAuthAccountExporter(CLOCK);
            assertThrows(VoidAuthAccountExporter.InvalidFormatException.class,
                    () -> exporter.importFromJson(badRecovery, target));
            assertThrows(VoidAuthAccountExporter.InvalidFormatException.class,
                    () -> exporter.importFromJson(autoWithoutPremium, target));
            assertEquals(0, target.list(0, 100).size());
        }
    }

    private static String singleAccount(String name, String hash) {
        return "{\"format\":\"voidauth-accounts\",\"version\":1,\"accounts\":[{"
                + "\"uuid\":\"" + UUID.randomUUID() + "\",\"name\":\"" + name + "\","
                + "\"passwordHash\":\"" + hash + "\",\"createdAt\":1}]}";
    }

    private static String duplicateUuidAccounts(String hash) {
        String uuid = UUID.randomUUID().toString();
        return "{\"format\":\"voidauth-accounts\",\"version\":1,\"accounts\":[{"
                + "\"uuid\":\"" + uuid + "\",\"name\":\"First_Dupe\","
                + "\"passwordHash\":\"" + hash + "\",\"createdAt\":1},{"
                + "\"uuid\":\"" + uuid + "\",\"name\":\"Second_Dupe\","
                + "\"passwordHash\":\"" + hash + "\",\"createdAt\":1}]}";
    }
}
