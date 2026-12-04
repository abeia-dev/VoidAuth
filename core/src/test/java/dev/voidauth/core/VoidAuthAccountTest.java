/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.util.UUID;
import org.junit.jupiter.api.Test;

final class VoidAuthAccountTest {
    @Test void diagnosticTextDoesNotExposePasswordHash() {
        String hash = "$argon2id$sensitive-stored-hash";
        var account = new VoidAuthAccount(UUID.randomUUID(), "Player", hash, 1L);
        assertFalse(account.toString().contains(hash));
        assertFalse(account.toString().contains("passwordHash"));
        assertTrue(account.toString().contains("Player"));
    }
}
