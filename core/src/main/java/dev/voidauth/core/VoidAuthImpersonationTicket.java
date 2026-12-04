/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.time.Clock;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Short-lived, single-use authorization for an administrator to enter with another
 * player's nickname.
 *
 * <p>Tickets only live in memory. Redeeming one never creates an automatic-login
 * grant, a premium proof or any other persistent account change.</p>
 */
public final class VoidAuthImpersonationTicket {
    /** Immutable authorization for one named target. */
    public record Ticket(UUID accountUuid, UUID playerUuid, String name, boolean original,
            String issuerName, UUID issuerUuid, String issuerAddress, long issuedAt, long expiresAt) {
        public Ticket {
            Objects.requireNonNull(accountUuid, "accountUuid");
            Objects.requireNonNull(playerUuid, "playerUuid");
            Objects.requireNonNull(issuerName, "issuerName");
            if (!VoidAuthNameAdmission.isValidNickname(name))
                throw new IllegalArgumentException("Invalid impersonation target name");
            if (expiresAt <= issuedAt) throw new IllegalArgumentException("Invalid ticket lifetime");
        }

        public boolean expired(long now) {
            return expiresAt <= now;
        }

        public boolean addressMatches(String address) {
            return issuerAddress == null || issuerAddress.equals(normalizeAddress(address));
        }
    }

    private final Clock clock;
    private final long ttlMillis;
    private final Map<String, Ticket> tickets = new ConcurrentHashMap<>();

    public VoidAuthImpersonationTicket(Clock clock, Duration ttl) {
        this.clock = Objects.requireNonNull(clock);
        if (ttl == null || ttl.isZero() || ttl.isNegative())
            throw new IllegalArgumentException("Invalid impersonation ticket TTL");
        this.ttlMillis = ttl.toMillis();
    }

    /**
     * Issues (or replaces) the ticket for the target name.
     *
     * @param issuerAddress address that must redeem the ticket, or {@code null} for console
     */
    public Ticket issue(UUID accountUuid, UUID playerUuid, String name, boolean original,
            String issuerName, UUID issuerUuid, String issuerAddress) {
        long now = clock.millis();
        Ticket ticket = new Ticket(accountUuid, playerUuid, name, original, issuerName, issuerUuid,
                normalizeAddress(issuerAddress), now, now + ttlMillis);
        tickets.put(key(name), ticket);
        purgeExpired(now);
        return ticket;
    }

    /** Checks a ticket without using it, so the login phase may let the connection through. */
    public boolean authorized(String name, String address) {
        if (name == null) return false;
        Ticket ticket = tickets.get(key(name));
        return ticket != null && !ticket.expired(clock.millis())
                && ticket.addressMatches(address);
    }

    /**
     * Atomically consumes the ticket. An expired ticket or a request from a different
     * address never authorizes, and a wrong address does not consume the ticket.
     */
    public Optional<Ticket> redeem(String name, String address) {
        if (!VoidAuthNameAdmission.isValidNickname(name)) return Optional.empty();
        long now = clock.millis();
        AtomicReference<Ticket> redeemed = new AtomicReference<>();
        tickets.computeIfPresent(key(name), (ignored, ticket) -> {
            if (ticket.expired(now)) return null;
            if (!ticket.addressMatches(address)) return ticket;
            redeemed.set(ticket);
            return null;
        });
        return Optional.ofNullable(redeemed.get());
    }

    public int size() {
        purgeExpired(clock.millis());
        return tickets.size();
    }

    /** Removes tickets whose deadline has passed. */
    public void purgeExpired() {
        purgeExpired(clock.millis());
    }

    public void clear() {
        tickets.clear();
    }

    private void purgeExpired(long now) {
        tickets.entrySet().removeIf(entry -> entry.getValue().expired(now));
    }

    private static String key(String name) {
        return name.toLowerCase(Locale.ROOT);
    }

    private static String normalizeAddress(String address) {
        if (address == null) return null;
        String trimmed = address.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
