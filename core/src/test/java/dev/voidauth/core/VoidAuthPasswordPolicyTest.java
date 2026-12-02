package dev.voidauth.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

final class VoidAuthPasswordPolicyTest {
    @TempDir Path directory;

    @Test void enforcesBoundsAndCaseInsensitiveBlockedList() {
        var policy = new VoidAuthPasswordPolicy(8, 12, List.of("password"));
        assertFalse(policy.accepts(null));
        assertFalse(policy.accepts("short".toCharArray()));
        assertFalse(policy.accepts("PASSWORD".toCharArray()));
        assertFalse(policy.accepts("much too long".toCharArray()));
        assertTrue(policy.accepts("safe pass".toCharArray()));
    }

    @Test void loadsCustomRulesAndRejectsWrongTypes() throws Exception {
        Path config = directory.resolve("config.yml");
        Files.writeString(config, "passwords:\n  minimum-length: 10\n  maximum-length: 20\n  blocked: [forbidden1]\n");
        var policy = VoidAuthPasswordPolicy.load(config);
        assertEquals(10, policy.minimumLength());
        assertFalse(policy.accepts("forbidden1".toCharArray()));
        Files.writeString(config, "passwords:\n  minimum-length: invalid\n");
        assertThrows(java.io.IOException.class, () -> VoidAuthPasswordPolicy.load(config));
        Files.writeString(config, "passwords: false\n");
        assertThrows(java.io.IOException.class, () -> VoidAuthPasswordPolicy.load(config));
    }
}
