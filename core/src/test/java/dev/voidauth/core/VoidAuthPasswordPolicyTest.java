/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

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
        assertTrue(policy.accepts("safe-pass1".toCharArray()));
    }

    @Test void rejectsWhitespaceAtEveryPosition() {
        var policy = new VoidAuthPasswordPolicy(8, 12, List.of("password"));
        assertFalse(policy.accepts(" safepass1".toCharArray()));
        assertFalse(policy.accepts("safe pass1".toCharArray()));
        assertFalse(policy.accepts("safepass1 ".toCharArray()));
    }

    @Test void rejectsTabsAndLineBreaks() {
        var policy = new VoidAuthPasswordPolicy(8, 12, List.of("password"));
        assertFalse(policy.accepts("safe\tpass1".toCharArray()));
        assertFalse(policy.accepts("safe\npass1".toCharArray()));
        assertFalse(policy.accepts("safe\r\npass1".toCharArray()));
    }

    @Test void rejectsUnicodeWhitespace() {
        var policy = new VoidAuthPasswordPolicy(8, 12, List.of("password"));
        assertFalse(policy.accepts("safe\u2003pass1".toCharArray()));
        assertFalse(policy.accepts("safe\u3000pass1".toCharArray()));
        assertFalse(policy.accepts("safe\u2009pass1".toCharArray()));
    }

    @Test void acceptsPasswordWithoutWhitespace() {
        var policy = new VoidAuthPasswordPolicy(8, 12, List.of("password"));
        assertTrue(policy.accepts("safe-pass1".toCharArray()));
        assertTrue(policy.accepts("SenhaForte9".toCharArray()));
    }

    @Test void reportsTheReasonOfEveryFailure() {
        var policy = new VoidAuthPasswordPolicy(8, 12, List.of("password"));
        assertEquals(VoidAuthPasswordPolicy.Rejection.NULL_PASSWORD, policy.rejectionReason(null).orElseThrow());
        assertEquals(VoidAuthPasswordPolicy.Rejection.TOO_SHORT, policy.rejectionReason("short".toCharArray()).orElseThrow());
        assertEquals(VoidAuthPasswordPolicy.Rejection.TOO_LONG,
                policy.rejectionReason("much too long".toCharArray()).orElseThrow());
        assertEquals(VoidAuthPasswordPolicy.Rejection.BLOCKED,
                policy.rejectionReason("PASSWORD".toCharArray()).orElseThrow());
        assertEquals(VoidAuthPasswordPolicy.Rejection.CONTAINS_WHITESPACE,
                policy.rejectionReason("safe pass1".toCharArray()).orElseThrow());
        assertEquals(VoidAuthPasswordPolicy.Rejection.CONTAINS_WHITESPACE,
                policy.rejectionReason("safe\tpass1".toCharArray()).orElseThrow());
        assertEquals(VoidAuthPasswordPolicy.Rejection.CONTAINS_WHITESPACE,
                policy.rejectionReason("safe\npass1".toCharArray()).orElseThrow());
        assertTrue(policy.rejectionReason("safe-pass1".toCharArray()).isEmpty());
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
