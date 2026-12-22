package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthPremiumAutoTest {
    @TempDir Path directory;

    @Test void automaticPremiumLoginNeedsAnExplicitLinkedOptIn() throws Exception {
        Path file = directory.resolve("premium-auto.db");
        UUID account = UUID.randomUUID();
        UUID premium = UUID.randomUUID();
        UUID other = UUID.randomUUID();
        try (var store = VoidAuthAccountStore.sqlite(file, 1)) {
            // Placeholder account (no bound Java identity yet): the first family-fix
            // bind is allowed; premium-auto still needs the explicit opt-in.
            assertTrue(store.insert(new VoidAuthAccount(account, "OwnedName", "hash", 1)));
            assertFalse(store.premiumAutoEnabled(account));
            assertFalse(store.enablePremiumAuto(account, premium));
            assertTrue(store.bindVerifiedIdentity(account, VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premium));
            assertFalse(store.enablePremiumAuto(other, premium));
            assertFalse(store.premiumAutoEnabled(account));
            assertTrue(store.enablePremiumAuto(account, premium));
            assertTrue(store.premiumAutoEnabled(account));
        }
        try (var reopened = VoidAuthAccountStore.sqlite(file, 1)) {
            assertTrue(reopened.premiumAutoEnabled(account));
            assertTrue(reopened.delete(account, "hash"));
            assertFalse(reopened.premiumAutoEnabled(account));
        }
    }
}
