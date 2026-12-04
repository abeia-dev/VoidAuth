/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;

final class VoidAuthPasswordStorageTest {
    @Test void hashesAndVerifiesWithoutExposingPassword() {
        VoidAuthPasswordStorage storage = new VoidAuthPasswordStorage(8192, 1, 1);
        String hash = storage.hash("correct-horse-battery".toCharArray());
        assertTrue(hash.startsWith("$argon2id$v=19$m=8192,t=1,p=1$"));
        assertFalse(hash.contains("correct-horse-battery"));
        assertTrue(storage.verify("correct-horse-battery".toCharArray(), hash));
        assertFalse(storage.verify("incorrect".toCharArray(), hash));
        assertFalse(storage.verify("correct-horse-battery".toCharArray(), "bad hash"));
    }

    @Test void defaultUsesResponsiveParameters() {
        VoidAuthPasswordStorage storage = new VoidAuthPasswordStorage();
        String hash = storage.hash("password".toCharArray());
        assertTrue(hash.startsWith("$argon2id$v=19$m=19456,t=2,p=1$"));
        assertFalse(storage.needsRehash(hash));
        assertTrue(new VoidAuthPasswordStorage(65536, 3, 2).needsRehash(hash));
    }

    @Test void detectsParameterChanges() {
        String hash = new VoidAuthPasswordStorage(8192, 1, 1).hash("password".toCharArray());
        assertFalse(new VoidAuthPasswordStorage(8192, 1, 1).needsRehash(hash));
        assertTrue(new VoidAuthPasswordStorage(8192, 2, 1).needsRehash(hash));
    }
}
