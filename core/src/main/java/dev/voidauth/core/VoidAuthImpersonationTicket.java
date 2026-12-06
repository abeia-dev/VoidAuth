package dev.voidauth.core;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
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
 *
 * <p>A ticket carries the explicit {@link VoidAuthAccountStore.IdentityKind} of the target
 * (typed variants {@code pirata}, {@code original} and {@code bedrock}); the boolean form is
 * kept as a source-compatible view. The TTL applied to newly issued tickets can be reloaded
 * at runtime without invalidating tickets that were already issued.</p>
 */
public final class VoidAuthImpersonationTicket {
    /** Shared human-readable UTC rendering for audit log lines. */
    private static final DateTimeFormatter UTC_FORMAT = DateTimeFormatter.ISO_INSTANT;

    /** Immutable authorization for one named target. */
    public record Ticket(UUID accountUuid, UUID playerUuid, String name,
            VoidAuthAccountStore.IdentityKind kind,
            String issuerName, UUID issuerUuid, String issuerAddress, long issuedAt, long expiresAt) {
        public Ticket {
            Objects.requireNonNull(accountUuid, "accountUuid");
            Objects.requireNonNull(playerUuid, "playerUuid");
            Objects.requireNonNull(issuerName, "issuerName");
            Objects.requireNonNull(kind, "kind");
            if (!VoidAuthNameAdmission.isValidNickname(name))
                throw new IllegalArgumentException("Invalid impersonation target name");
            if (expiresAt <= issuedAt) throw new IllegalArgumentException("Invalid ticket lifetime");
        }

        /** Source-compatible constructor for callers that still describe the target with a boolean. */
        public Ticket(UUID accountUuid, UUID playerUuid, String name, boolean original,
                String issuerName, UUID issuerUuid, String issuerAddress, long issuedAt, long expiresAt) {
            this(accountUuid, playerUuid, name,
                    original ? VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM
                            : VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE,
                    issuerName, issuerUuid, issuerAddress, issuedAt, expiresAt);
        }

        /** True when the ticket grants the passwordless original-account entry. */
        public boolean original() {
            return kind == VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM;
        }

        public boolean expired(long now) {
            return expiresAt <= now;
        }

        public boolean addressMatches(String address) {
            return issuerAddress == null || issuerAddress.equals(normalizeAddress(address));
        }

        /** Human-readable UTC expiry for log lines, e.g. {@code expires at 2026-12-05T12:34:56Z}. */
        public String expiresAtUtc() {
            return formatUtc(expiresAt);
        }
    }

    private final Clock clock;
    private volatile long ttlMillis;
    private final Map<String, Ticket> tickets = new ConcurrentHashMap<>();

    public VoidAuthImpersonationTicket(Clock clock, Duration ttl) {
        this.clock = Objects.requireNonNull(clock);
        if (ttl == null || ttl.isZero() || ttl.isNegative())
            throw new IllegalArgumentException("Invalid impersonation ticket TTL");
        this.ttlMillis = ttl.toMillis();
    }

    /**
     * Issues (or replaces) the ticket for the target name with an explicit identity kind.
     *
     * @param issuerAddress address that must redeem the ticket, or {@code null} when the ticket
     *                      may be redeemed from any address (console or a player issuer whose
     *                      login address is not guaranteed to match their live socket address)
     */
    public Ticket issue(UUID accountUuid, UUID playerUuid, String name,
            VoidAuthAccountStore.IdentityKind kind, String issuerName, UUID issuerUuid,
            String issuerAddress) {
        long now = clock.millis();
        Ticket ticket = new Ticket(accountUuid, playerUuid, name, kind, issuerName, issuerUuid,
                normalizeAddress(issuerAddress), now, now + ttlMillis);
        tickets.put(key(name), ticket);
        purgeExpired(now);
        return ticket;
    }

    /** Source-compatible overload describing the target with a boolean instead of a kind. */
    public Ticket issue(UUID accountUuid, UUID playerUuid, String name, boolean original,
            String issuerName, UUID issuerUuid, String issuerAddress) {
        return issue(accountUuid, playerUuid, name,
                original ? VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM
                        : VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE,
                issuerName, issuerUuid, issuerAddress);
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

    /** The TTL currently applied to newly issued tickets. */
    public Duration ttl() {
        return Duration.ofMillis(ttlMillis);
    }

    /**
     * Replaces the TTL used by future tickets (reload support). Tickets that were already
     * issued keep their original deadline; a pending ticket is never silently extended.
     */
    public void updateTtl(Duration ttl) {
        if (ttl == null || ttl.isZero() || ttl.isNegative())
            throw new IllegalArgumentException("Invalid impersonation ticket TTL");
        this.ttlMillis = ttl.toMillis();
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

    /** Renders an epoch-millis timestamp as a human-readable UTC instant for audit logs. */
    public static String formatUtc(long epochMillis) {
        return UTC_FORMAT.format(Instant.ofEpochMilli(epochMillis));
    }

    private void purgeExpired(long now) {
        tickets.entrySet().removeIf(entry -> entry.getValue().expired(now));
    }

    private static String key(String name) {
        return name.toLowerCase(Locale.ROOT);
    }

    /**
     * Normalizes an address for comparison: trims it, drops an IPv6 zone index and collapses
     * the IPv4-mapped IPv6 form, so one host presenting {@code ::ffff:192.0.2.10} and
     * {@code 192.0.2.10} on consecutive connections still matches.
     */
    private static String normalizeAddress(String address) {
        if (address == null) return null;
        String trimmed = address.trim();
        if (trimmed.isEmpty()) return null;
        int zone = trimmed.indexOf('%');
        if (zone >= 0) trimmed = trimmed.substring(0, zone);
        if (trimmed.regionMatches(true, 0, "::ffff:", 0, 7)) trimmed = trimmed.substring(7);
        return trimmed.toLowerCase(Locale.ROOT);
    }
}
