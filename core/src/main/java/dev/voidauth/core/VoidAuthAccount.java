/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.util.UUID;

public record VoidAuthAccount(UUID uuid, String name, String passwordHash, long createdAt) {
    @Override public String toString() {
        return "VoidAuthAccount[uuid=" + uuid + ", name=" + name + ", createdAt=" + createdAt + "]";
    }
}
