package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthOfflineAdmissionTest {
    @TempDir Path directory;

    @Test void acceptsOnlyNamesConfirmedOfflineAndOwnedByTheSameUuid() throws Exception {
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("offline.db"), 1)) {
            UUID id = UUID.randomUUID();
            accounts.insert(new VoidAuthAccount(id, "LocalPlayer", "hash", 1));
            assertEquals(VoidAuthOfflineAdmission.Decision.ALLOW,
                    admission(accounts, VoidAuthProfileVerifier.Status.OFFLINE).check("LocalPlayer", id));
            assertEquals(VoidAuthOfflineAdmission.Decision.NAME_RESERVED,
                    admission(accounts, VoidAuthProfileVerifier.Status.OFFLINE).check("localplayer", id));
            assertEquals(VoidAuthOfflineAdmission.Decision.NAME_RESERVED,
                    admission(accounts, VoidAuthProfileVerifier.Status.OFFLINE).check("LocalPlayer", UUID.randomUUID()));
            assertEquals(VoidAuthOfflineAdmission.Decision.PREMIUM_NAME,
                    admission(accounts, VoidAuthProfileVerifier.Status.PREMIUM).check("LocalPlayer", id));
            assertEquals(VoidAuthOfflineAdmission.Decision.UNAVAILABLE,
                    admission(accounts, VoidAuthProfileVerifier.Status.UNAVAILABLE).check("LocalPlayer", id));
            assertEquals(VoidAuthOfflineAdmission.Decision.UNAVAILABLE,
                    admission(accounts, VoidAuthProfileVerifier.Status.INVALID).check("Bad Name", id));
            assertEquals(VoidAuthOfflineAdmission.Decision.ALLOW,
                    admission(accounts, VoidAuthProfileVerifier.Status.OFFLINE).check("NewPlayer", UUID.randomUUID()));
        }
    }

    @Test void acceptsImportedAccountWithSeparateInternalAndOfflineIds() throws Exception {
        try (var accounts = VoidAuthAccountStore.sqlite(directory.resolve("imported.db"), 1)) {
            UUID internalId = UUID.randomUUID();
            UUID offlineId = VoidAuthLegacyImport.offlineUuid("ImportedPlayer");
            accounts.insert(new VoidAuthAccount(internalId, "ImportedPlayer", "hash", 1),
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offlineId);
            var admission = admission(accounts, VoidAuthProfileVerifier.Status.OFFLINE);
            assertEquals(VoidAuthOfflineAdmission.Decision.ALLOW, admission.check("ImportedPlayer", offlineId));
            assertEquals(VoidAuthOfflineAdmission.Decision.NAME_RESERVED,
                    admission.check("ImportedPlayer", internalId));
        }
    }

    private static VoidAuthOfflineAdmission admission(VoidAuthAccountStore accounts,
            VoidAuthProfileVerifier.Status status) {
        VoidAuthProfileVerifier verifier = new VoidAuthProfileVerifier() {
            @Override public Result lookup(String name) { return new Result(status, null, name); }
            @Override public Result hasJoined(String name, UUID expectedUuid, String serverIdHash) {
                throw new UnsupportedOperationException();
            }
        };
        return new VoidAuthOfflineAdmission(accounts, verifier);
    }
}
