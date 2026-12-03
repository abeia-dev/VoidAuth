/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/** Idempotent connection accounting, independent of password failures. */
public final class VoidAuthConnectionLimiter {
    private final int maximumPerAddress;
    private final Map<UUID, String> connections = new HashMap<>();
    private final Map<String, Integer> counts = new HashMap<>();

    public VoidAuthConnectionLimiter(int maximumPerAddress) {
        if (maximumPerAddress < 1) throw new IllegalArgumentException("Connection limit must be positive");
        this.maximumPerAddress = maximumPerAddress;
    }

    public synchronized boolean acquire(UUID connection, String address) {
        Objects.requireNonNull(connection);
        Objects.requireNonNull(address);
        String existing = connections.get(connection);
        if (existing != null) return existing.equals(address);
        int count = counts.getOrDefault(address, 0);
        if (count >= maximumPerAddress) return false;
        connections.put(connection, address);
        counts.put(address, count + 1);
        return true;
    }

    public synchronized void release(UUID connection) {
        String address = connections.remove(connection);
        if (address == null) return;
        int count = counts.get(address) - 1;
        if (count == 0) counts.remove(address);
        else counts.put(address, count);
    }
}
