/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Expires pending logins; authenticated connections last until disconnect. */
public final class VoidAuthSessionStore {
    public enum Identity { JAVA_PREMIUM, JAVA_OFFLINE, BEDROCK }
    public record Session(UUID uuid, UUID accountUuid, String address, Identity identity,
            boolean authenticated, long expiresAt) { }

    private final Clock clock;
    private final long ttlMillis;
    private final Map<UUID, Session> live = new ConcurrentHashMap<>();

    public VoidAuthSessionStore(Clock clock, Duration ttl) {
        if (ttl == null || ttl.isNegative() || ttl.isZero()) throw new IllegalArgumentException("Invalid session TTL");
        this.clock = Objects.requireNonNull(clock);
        this.ttlMillis = ttl.toMillis();
    }

    public void begin(UUID uuid, String address, Identity verifiedIdentity) {
        begin(uuid, uuid, address, verifiedIdentity);
    }

    public void begin(UUID uuid, UUID accountUuid, String address, Identity verifiedIdentity) {
        Objects.requireNonNull(uuid);
        Objects.requireNonNull(accountUuid);
        Objects.requireNonNull(address);
        Objects.requireNonNull(verifiedIdentity);
        live.put(uuid, new Session(uuid, accountUuid, address, verifiedIdentity, false, clock.millis() + ttlMillis));
    }

    public boolean authenticate(UUID uuid, String address) {
        long now = clock.millis();
        Session result = live.computeIfPresent(uuid, (ignored, session) ->
                session.address().equals(address) && session.expiresAt() > now
                        ? new Session(uuid, session.accountUuid(), address, session.identity(), true, Long.MAX_VALUE)
                        : session);
        return result != null && result.authenticated() && result.address().equals(address) && result.expiresAt() > now;
    }

    public boolean isAuthenticated(UUID uuid) {
        Session session = live.get(uuid);
        return session != null && session.authenticated() && session.expiresAt() > clock.millis();
    }

    public Optional<Session> authenticatedSession(UUID uuid, String address) {
        Session session = live.get(uuid);
        return session != null && session.authenticated() && session.address().equals(address)
                && session.expiresAt() > clock.millis() ? Optional.of(session) : Optional.empty();
    }

    public Optional<UUID> accountUuid(UUID uuid) {
        Session session = live.get(uuid);
        return session != null && session.expiresAt() > clock.millis()
                ? Optional.of(session.accountUuid()) : Optional.empty();
    }

    public boolean isAuthenticatedOffline(UUID uuid, String address) {
        Session session = live.get(uuid);
        return session != null && session.identity() == Identity.JAVA_OFFLINE
                && session.authenticated() && session.address().equals(address)
                && session.expiresAt() > clock.millis();
    }

    public boolean isPendingOffline(UUID uuid, String address) {
        Session session = live.get(uuid);
        return session != null && session.identity() == Identity.JAVA_OFFLINE
                && !session.authenticated() && session.address().equals(address)
                && session.expiresAt() > clock.millis();
    }

    public void disconnect(UUID uuid) { live.remove(uuid); }

    public boolean isExpired(UUID uuid) {
        Session session = live.get(uuid);
        return session != null && !session.authenticated() && session.expiresAt() <= clock.millis();
    }
}
