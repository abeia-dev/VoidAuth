/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

final class VoidAuthAccountPageTest {
    @TempDir Path directory;
    @Test void pagesWithoutExposingHashes() throws Exception {
        try (var store = VoidAuthAccountStore.sqlite(directory.resolve("pages.db"), 1)) {
            for (int i = 1; i <= 3; i++) store.insert(new VoidAuthAccount(new UUID(0, i), "Player" + i, "secret-hash", i));
            assertEquals("Player1", store.list(0, 1).get(0).name());
            assertEquals("Player2", store.list(1, 1).get(0).name());
            assertEquals(1, store.list(2, 10).size());
            assertTrue(store.list(3, 10).isEmpty());
            assertFalse(store.list(0, 10).toString().contains("secret-hash"));
            assertThrows(IllegalArgumentException.class, () -> store.list(-1, 10));
            assertThrows(IllegalArgumentException.class, () -> store.list(0, 101));
        }
    }
}
