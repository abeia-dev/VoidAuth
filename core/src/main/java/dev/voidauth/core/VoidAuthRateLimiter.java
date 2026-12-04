/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/** Tracks failures independently for account names and remote addresses. */
public final class VoidAuthRateLimiter {
    private final Clock clock;
    private final long windowMillis;
    private final long cooldownMillis;
    private final int maxFailures;
    private final Map<String, Attempt> names = new HashMap<>();
    private final Map<String, Attempt> addresses = new HashMap<>();

    public VoidAuthRateLimiter(Clock clock, Duration window, Duration cooldown, int maxFailures) {
        if (window.isNegative() || window.isZero() || cooldown.isNegative() || cooldown.isZero()
                || maxFailures < 1) throw new IllegalArgumentException("Invalid rate limit settings");
        this.clock = clock;
        this.windowMillis = window.toMillis();
        this.cooldownMillis = cooldown.toMillis();
        this.maxFailures = maxFailures;
    }

    public synchronized Duration retryAfter(String name, String address) {
        long now = clock.millis();
        return Duration.ofMillis(Math.max(remaining(names.get(normalize(name)), now), remaining(addresses.get(address), now)));
    }

    public synchronized void failure(String name, String address) {
        long now = clock.millis();
        fail(names, normalize(name), now);
        fail(addresses, address, now);
    }

    public synchronized void success(String name, String address) {
        names.remove(normalize(name));
        addresses.remove(address);
    }

    public synchronized int cleanup() {
        long now = clock.millis();
        int before = names.size() + addresses.size();
        names.values().removeIf(attempt -> now - attempt.startedAt >= windowMillis && attempt.blockedUntil <= now);
        addresses.values().removeIf(attempt -> now - attempt.startedAt >= windowMillis && attempt.blockedUntil <= now);
        return before - names.size() - addresses.size();
    }

    public record VoidAuthLimitStatus(int trackedNames, int trackedAddresses, long blockedNames, long blockedAddresses) { }

    public synchronized VoidAuthLimitStatus status() {
        long now = clock.millis();
        return new VoidAuthLimitStatus(names.size(), addresses.size(),
                names.values().stream().filter(attempt -> attempt.blockedUntil > now).count(),
                addresses.values().stream().filter(attempt -> attempt.blockedUntil > now).count());
    }

    private void fail(Map<String, Attempt> attempts, String key, long now) {
        Attempt current = attempts.get(key);
        if (current == null || (now - current.startedAt >= windowMillis && current.blockedUntil <= now))
            current = new Attempt(now);
        current.failures++;
        if (current.failures >= maxFailures) {
            long multiplier = Math.min(16, 1L << Math.min(4, current.failures - maxFailures));
            current.blockedUntil = Math.max(current.blockedUntil, now + cooldownMillis * multiplier);
        }
        attempts.put(key, current);
    }

    private long remaining(Attempt attempt, long now) {
        return attempt == null ? 0 : Math.max(0, attempt.blockedUntil - now);
    }

    private static String normalize(String name) {
        return java.util.Objects.requireNonNull(name, "name").toLowerCase(java.util.Locale.ROOT);
    }

    private static final class Attempt {
        private final long startedAt;
        private int failures;
        private long blockedUntil;
        private Attempt(long startedAt) { this.startedAt = startedAt; }
    }
}
