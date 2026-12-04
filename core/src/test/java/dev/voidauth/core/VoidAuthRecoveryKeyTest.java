/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthRecoveryKeyTest {
    @TempDir Path directory;

    @Test void reusesLocalKeyAndRejectsCorruption() throws Exception {
        byte[] first = VoidAuthRecoveryKey.loadOrCreate(directory, Map.of());
        assertEquals(32, first.length);
        assertArrayEquals(first, VoidAuthRecoveryKey.loadOrCreate(directory, Map.of()));
        Files.write(directory.resolve("recovery.key"), new byte[4]);
        assertThrows(Exception.class, () -> VoidAuthRecoveryKey.loadOrCreate(directory, Map.of()));
    }

    @Test void environmentKeyOverridesLocalFile() throws Exception {
        byte[] expected = new byte[32];
        expected[0] = 7;
        assertArrayEquals(expected, VoidAuthRecoveryKey.loadOrCreate(directory,
                Map.of("VOIDAUTH_RECOVERY_KEY", Base64.getEncoder().encodeToString(expected))));
        assertFalse(Files.exists(directory.resolve("recovery.key")));
    }
}
