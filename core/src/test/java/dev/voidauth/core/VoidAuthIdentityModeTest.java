/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthIdentityModeTest {
    @TempDir Path directory;

    @Test void defaultsToBothAccountTypesAndRequiresARecognizedTextValue() throws Exception {
        Path config = directory.resolve("config.yml");
        Files.writeString(config, "storage: {mode: LOCAL}\n");
        assertEquals(VoidAuthIdentityMode.MIXED, VoidAuthIdentityMode.load(config));
        Files.writeString(config, "authentication: {identity-mode: AUTO}\n");
        assertEquals(VoidAuthIdentityMode.MIXED, VoidAuthIdentityMode.load(config));
        Files.writeString(config, "authentication: {identity-mode: OFFLINE_ONLY}\n");
        assertEquals(VoidAuthIdentityMode.OFFLINE_ONLY, VoidAuthIdentityMode.load(config));
        Files.writeString(config, "authentication: {identity-mode: mixed}\n");
        assertEquals(VoidAuthIdentityMode.MIXED, VoidAuthIdentityMode.load(config));
        Files.writeString(config, "authentication: {identity-mode: proxy}\n");
        assertEquals(VoidAuthIdentityMode.PROXY, VoidAuthIdentityMode.load(config));
        Files.writeString(config, "authentication: {identity-mode: 42}\n");
        assertThrows(java.io.IOException.class, () -> VoidAuthIdentityMode.load(config));
    }
}
