package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.time.*;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Every direction of the authentication-form switch (pirata / Mojang / Ely.by),
 * plus the refusal cases: wrong password, identity bound to another account,
 * expired staging and name mismatch. Staging alone must never change anything.
 */
final class VoidAuthAuthKindSwitchTest {
    @TempDir Path directory;

    private static final VoidAuthAccountStore.IdentityKind OFFLINE =
            VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE;
    private static final VoidAuthAccountStore.IdentityKind PREMIUM =
            VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM;
    private static final VoidAuthAccountStore.IdentityKind ELYBY =
            VoidAuthAccountStore.IdentityKind.ELYBY;

    private final AtomicReference<Instant> now =
            new AtomicReference<>(Instant.parse("2026-11-28T00:00:00Z"));

    private Clock clock() {
        return new Clock() {
            public ZoneId getZone() { return ZoneOffset.UTC; }
            public Clock withZone(ZoneId zone) { return this; }
            public Instant instant() { return now.get(); }
        };
    }

    private static UUID offlineUuid(String name) {
        return VoidAuthImpersonationTargets.offlineUuid(name);
    }

    @Test void pirateToMojangStagedCompletesOnVerifiedLogin() throws Exception {
        Clock clock = clock();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("switch1.db"), 1)) {
            var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
            var auth = new VoidAuthAuthService(store, passwords, clock);
            var premium = new VoidAuthPremiumAccountService(store, clock);
            var kinds = new VoidAuthAuthKindSwitchService(store, passwords, clock);
            UUID account = offlineUuid("SwitchPirate");
            UUID mojang = UUID.randomUUID();
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.register(account, "SwitchPirate", "first-secret".toCharArray(),
                            "first-secret".toCharArray(), OFFLINE));
            assertEquals(OFFLINE, kinds.currentKind(account).orElseThrow());

            assertEquals(VoidAuthAuthKindSwitchService.Result.SUCCESS,
                    kinds.stageVerified(account, PREMIUM, mojang, kinds.stagedExpiry()));
            // Staging alone changes nothing.
            assertEquals(OFFLINE, kinds.currentKind(account).orElseThrow());
            assertTrue(store.resolveIdentity(PREMIUM, mojang).isEmpty());

            var resolution = premium.resolve(mojang, "SwitchPirate");
            assertTrue(resolution.automatic());
            assertEquals(account, resolution.accountUuid());
            assertEquals(PREMIUM, kinds.currentKind(account).orElseThrow());
            assertTrue(store.findIdentity(OFFLINE, account).isEmpty());
            assertEquals(mojang, store.findIdentity(PREMIUM, account).orElseThrow());
            assertTrue(store.premiumAutoEnabled(account));
            // The existing password survives the switch.
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.login(account, "first-secret".toCharArray()));
        }
    }

    @Test void mojangToPirateSetsPasswordAndDropsAutoGrant() throws Exception {
        Clock clock = clock();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("switch2.db"), 1)) {
            var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
            var auth = new VoidAuthAuthService(store, passwords, clock);
            var premium = new VoidAuthPremiumAccountService(store, clock);
            var kinds = new VoidAuthAuthKindSwitchService(store, passwords, clock);
            UUID mojang = UUID.randomUUID();
            var resolution = premium.resolve(mojang, "SwitchMojang");
            assertTrue(resolution.automatic());
            assertEquals(PREMIUM, kinds.currentKind(mojang).orElseThrow());
            assertFalse(kinds.hasPassword(store.find(mojang).orElseThrow()));

            assertEquals(VoidAuthAuthKindSwitchService.Result.INVALID_PASSWORD,
                    kinds.switchToOffline(mojang, null,
                            "new-secret".toCharArray(), "other-secret".toCharArray()));
            assertEquals(PREMIUM, kinds.currentKind(mojang).orElseThrow());

            assertEquals(VoidAuthAuthKindSwitchService.Result.SUCCESS,
                    kinds.switchToOffline(mojang, null,
                            "new-secret".toCharArray(), "new-secret".toCharArray()));
            assertEquals(OFFLINE, kinds.currentKind(mojang).orElseThrow());
            assertTrue(store.findIdentity(PREMIUM, mojang).isEmpty());
            assertFalse(store.premiumAutoEnabled(mojang));
            assertEquals(offlineUuid("SwitchMojang"),
                    store.findIdentity(OFFLINE, mojang).orElseThrow());
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.login(mojang, "new-secret".toCharArray()));
        }
    }

    @Test void mojangToElybyStagedAndElybyToMojangImmediate() throws Exception {
        Clock clock = clock();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("switch3.db"), 1)) {
            var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
            var premium = new VoidAuthPremiumAccountService(store, clock);
            var kinds = new VoidAuthAuthKindSwitchService(store, passwords, clock);
            UUID mojang = UUID.randomUUID();
            UUID elyby = UUID.randomUUID();
            premium.resolve(mojang, "SwitchMojEly");
            assertEquals(VoidAuthAuthKindSwitchService.Result.SUCCESS,
                    kinds.stageVerified(mojang, ELYBY, elyby, kinds.stagedExpiry()));
            var resolution = premium.resolve(elyby, "SwitchMojEly",
                    VoidAuthAccountStore.KIND_ELYBY);
            assertTrue(resolution.automatic());
            assertEquals(mojang, resolution.accountUuid());
            assertEquals(ELYBY, kinds.currentKind(mojang).orElseThrow());
            assertTrue(store.findIdentity(PREMIUM, mojang).isEmpty());

            UUID mojang2 = UUID.randomUUID();
            assertEquals(VoidAuthAuthKindSwitchService.Result.SUCCESS,
                    kinds.switchToVerified(mojang, PREMIUM, mojang2));
            assertEquals(PREMIUM, kinds.currentKind(mojang).orElseThrow());
            assertTrue(store.findIdentity(ELYBY, mojang).isEmpty());
            assertEquals(VoidAuthAuthKindSwitchService.Result.ALREADY,
                    kinds.switchToVerified(mojang, PREMIUM, mojang2));
        }
    }

    @Test void elybyToPirateWithPasswordWrongPasswordLeavesEverythingUnchanged()
            throws Exception {
        Clock clock = clock();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("switch4.db"), 1)) {
            var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
            var auth = new VoidAuthAuthService(store, passwords, clock);
            var kinds = new VoidAuthAuthKindSwitchService(store, passwords, clock);
            UUID account = offlineUuid("SwitchElyPirate");
            UUID elyby = UUID.randomUUID();
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.register(account, "SwitchElyPirate", "first-secret".toCharArray(),
                            "first-secret".toCharArray(), OFFLINE));
            assertEquals(VoidAuthAuthKindSwitchService.Result.SUCCESS,
                    kinds.switchToVerified(account, ELYBY, elyby));
            assertEquals(ELYBY, kinds.currentKind(account).orElseThrow());

            assertEquals(VoidAuthAuthKindSwitchService.Result.WRONG_PASSWORD,
                    kinds.switchToOffline(account, "wrong-secret".toCharArray(), null, null));
            assertEquals(ELYBY, kinds.currentKind(account).orElseThrow());
            assertEquals(elyby, store.findIdentity(ELYBY, account).orElseThrow());

            assertEquals(VoidAuthAuthKindSwitchService.Result.SUCCESS,
                    kinds.switchToOffline(account, "first-secret".toCharArray(), null, null));
            assertEquals(OFFLINE, kinds.currentKind(account).orElseThrow());
            assertEquals(VoidAuthAuthKindSwitchService.Result.ALREADY,
                    kinds.switchToOffline(account, "first-secret".toCharArray(), null, null));
            assertEquals(VoidAuthAuthService.Result.SUCCESS,
                    auth.login(account, "first-secret".toCharArray()));
        }
    }

    @Test void identityBoundToAnotherAccountAlwaysFails() throws Exception {
        Clock clock = clock();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("switch5.db"), 1)) {
            var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
            var auth = new VoidAuthAuthService(store, passwords, clock);
            var kinds = new VoidAuthAuthKindSwitchService(store, passwords, clock);
            UUID first = offlineUuid("SwitchFirst");
            UUID second = offlineUuid("SwitchSecond");
            UUID mojang = UUID.randomUUID();
            auth.register(first, "SwitchFirst", "first-secret".toCharArray(),
                    "first-secret".toCharArray(), OFFLINE);
            auth.register(second, "SwitchSecond", "second-secret".toCharArray(),
                    "second-secret".toCharArray(), OFFLINE);
            assertEquals(VoidAuthAuthKindSwitchService.Result.SUCCESS,
                    kinds.switchToVerified(first, PREMIUM, mojang));
            assertEquals(VoidAuthAuthKindSwitchService.Result.CONFLICT,
                    kinds.switchToVerified(second, PREMIUM, mojang));
            assertEquals(VoidAuthAuthKindSwitchService.Result.CONFLICT,
                    kinds.stageVerified(second, PREMIUM, mojang, kinds.stagedExpiry()));
            assertEquals(OFFLINE, kinds.currentKind(second).orElseThrow());
            assertEquals(PREMIUM, kinds.currentKind(first).orElseThrow());
        }
    }

    @Test void expiredOrMismatchedStagingNeverSwitches() throws Exception {
        Clock clock = clock();
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("switch6.db"), 1)) {
            var passwords = new VoidAuthPasswordStorage(8192, 1, 1);
            var auth = new VoidAuthAuthService(store, passwords, clock);
            var premium = new VoidAuthPremiumAccountService(store, clock);
            var kinds = new VoidAuthAuthKindSwitchService(store, passwords, clock);
            UUID account = offlineUuid("SwitchStale");
            UUID expiredMojang = UUID.randomUUID();
            UUID mismatchedMojang = UUID.randomUUID();
            auth.register(account, "SwitchStale", "first-secret".toCharArray(),
                    "first-secret".toCharArray(), OFFLINE);
            assertEquals(VoidAuthAuthKindSwitchService.Result.SUCCESS,
                    kinds.stageVerified(account, PREMIUM, expiredMojang,
                            clock.millis() - 1));
            // The pirata-first nickname is fixed for everyone else (anti-conflict):
            // an expired switch proof is denied instead of offered the password.
            assertThrows(VoidAuthAccountStore.FirstFormConflictException.class,
                    () -> premium.resolve(expiredMojang, "SwitchStale"));
            assertEquals(OFFLINE, kinds.currentKind(account).orElseThrow());

            assertEquals(VoidAuthAuthKindSwitchService.Result.SUCCESS,
                    kinds.stageVerified(account, PREMIUM, mismatchedMojang,
                            kinds.stagedExpiry()));
            premium.resolve(mismatchedMojang, "SomebodyElse");
            assertEquals(OFFLINE, kinds.currentKind(account).orElseThrow());
            assertTrue(store.findIdentity(PREMIUM, account).isEmpty());
        }
    }
}
