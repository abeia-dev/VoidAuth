package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Profiles are data-only, versioned and strictly validated: no SQL, no secrets, no scripts. */
final class VoidAuthImportProfileTest {

    @Test void builtinsCoverTheAuditedSources() {
        Map<String, VoidAuthImportProfile> builtins = VoidAuthImportProfiles.builtins();
        assertEquals(7, builtins.size());
        for (String id : List.of("authme", "openlogin", "nlogin", "fastlogin", "librelogin", "limboauth",
                "loginsecurity")) {
            assertTrue(builtins.containsKey(id), id);
            assertTrue(VoidAuthImportProfiles.builtin(id).isPresent(), id);
        }
        // lookup is case-insensitive; unknown ids are empty, never guessed
        assertTrue(VoidAuthImportProfiles.builtin("AuthMe").isPresent());
        assertTrue(VoidAuthImportProfiles.builtin("nope").isEmpty());
        assertTrue(VoidAuthImportProfiles.builtin(null).isEmpty());
    }

    @Test void noBuiltinAllowsPlaintextOrUnregisteredByDefault() {
        for (VoidAuthImportProfile profile : VoidAuthImportProfiles.builtins().values()) {
            assertFalse(profile.plaintextAllowed(), profile.id());
            if (!profile.id().equals("fastlogin")) {
                assertFalse(profile.unregisteredAllowed(), profile.id());
            }
        }
        // FastLogin has no password column at all: unregistered is the documented opt-in
        assertTrue(VoidAuthImportProfiles.fastlogin().unregisteredAllowed());
        assertTrue(VoidAuthImportProfiles.fastlogin().credentialColumns().isEmpty());
    }

    @Test void algorithmMappingsAreDataOnly() {
        VoidAuthImportProfile librelogin = VoidAuthImportProfiles.librelogin();
        assertEquals("algo", librelogin.algorithmColumn());
        assertEquals("salt", librelogin.saltColumn());
        assertEquals(VoidAuthHashFormat.BCRYPT, librelogin.algorithmNames().get("BCrypt-2A"));
        assertEquals(VoidAuthHashFormat.ARGON2ID, librelogin.algorithmNames().get("Argon2-ID"));
        VoidAuthImportProfile loginsecurity = VoidAuthImportProfiles.loginsecurity();
        assertEquals(VoidAuthHashFormat.BCRYPT, loginsecurity.algorithmIds().get(7));
        assertEquals(VoidAuthHashFormat.UNKNOWN, loginsecurity.algorithmIds().get(11));
    }

    @Test void rejectsDangerousIdentifiersAndValues() {
        // SQL injection attempts in identifiers are rejected
        assertThrows(IllegalArgumentException.class, () -> profile("p", "accounts; DROP TABLE accounts", null));
        assertThrows(IllegalArgumentException.class, () -> profile("p", "accounts", List.of("name\";--")));
        assertThrows(IllegalArgumentException.class, () -> new VoidAuthImportProfile(
                "bad id", 1, "t", List.of("name"), List.of("password"), "salt col", null, Map.of(), Map.of(),
                List.of(), List.of(), null, null, List.of(), false, false, 100));
        assertThrows(IllegalArgumentException.class, () -> profile("p", "t", List.of()));
        assertThrows(IllegalArgumentException.class, () -> profileVersion0());
        assertThrows(IllegalArgumentException.class, () -> profileMaxRows(0));
        assertThrows(IllegalArgumentException.class,
                () -> profileMaxRows(VoidAuthImportProfile.ABSOLUTE_MAX_ROWS + 1));
        // a null algorithm mapping is rejected before the profile can be used
        assertThrows(RuntimeException.class, () -> profileAlgoNullValue());
    }

    @Test void withTableKeepsIdentityAndVersion() {
        VoidAuthImportProfile nlogin = VoidAuthImportProfiles.nlogin();
        VoidAuthImportProfile custom = nlogin.withTable("custom_nlogin");
        assertEquals("nlogin", custom.id());
        assertEquals(nlogin.version(), custom.version());
        assertEquals("custom_nlogin", custom.table());
        assertEquals(nlogin.nameColumns(), custom.nameColumns());
    }

    private static VoidAuthImportProfile profile(String id, String table, List<String> names) {
        return new VoidAuthImportProfile(id, 1, table,
                names == null ? List.of("name") : names, List.of("password"), null, null, Map.of(), Map.of(),
                List.of(), List.of(), null, null, List.of(), false, false, 100);
    }

    private static VoidAuthImportProfile profileVersion0() {
        return new VoidAuthImportProfile("p", 0, "t", List.of("name"), List.of("password"), null, null,
                Map.of(), Map.of(), List.of(), List.of(), null, null, List.of(), false, false, 100);
    }

    private static VoidAuthImportProfile profileMaxRows(int maxRows) {
        return new VoidAuthImportProfile("p", 1, "t", List.of("name"), List.of("password"), null, null,
                Map.of(), Map.of(), List.of(), List.of(), null, null, List.of(), false, false, maxRows);
    }

    private static VoidAuthImportProfile profileAlgoNullValue() {
        Map<String, VoidAuthHashFormat> broken = new java.util.HashMap<>();
        broken.put("BROKEN", null);
        return new VoidAuthImportProfile("p", 1, "t", List.of("name"), List.of("password"), null, "algo",
                broken, Map.of(), List.of(), List.of(), null, null, List.of(), false, false, 100);
    }
}
