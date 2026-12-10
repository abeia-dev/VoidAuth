package dev.voidauth.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.Locale;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.jspecify.annotations.NonNull;

/**
 * Persistent auto-login grants for offline ("pirata") accounts: a password login grants at most
 * 24 hours for one account and IP.
 *
 * <p>The grant can be switched off (config key {@code authentication.auto-login-offline}, enabled by
 * default). While disabled, {@link #remember} never writes a grant and {@link #eligible} never honors
 * one, so every offline reconnect requires the password again. Existing database grants are left
 * untouched and simply ignored; they become usable again if the option is turned back on.
 * Premium/original logins and the administrative last-IP tracking ({@link #recordLoginIp} and
 * {@link #namesByIp}) are unaffected either way.</p>
 */
public final class VoidAuthAutoLoginService {
    public static final class LoginProof {
        private final UUID accountUuid;
        private final String address;
        private final boolean offline;
        private final String credentialTag;

        private LoginProof(UUID accountUuid, String address, boolean offline, String credentialTag) {
            this.accountUuid = accountUuid;
            this.address = address;
            this.offline = offline;
            this.credentialTag = credentialTag;
        }

        /** Keyed tag of the credential the proof was captured against; never logged or stored raw. */
        String credentialTag() {
            return credentialTag;
        }
    }

    private final VoidAuthAccountStore accounts;
    private final VoidAuthSessionStore sessions;
    private final Clock clock;
    private final byte[] key;
    private volatile boolean autoLoginOffline;
    private volatile boolean pirateSessions;

    /** Convenience constructor with both offline grant flags enabled (the default behavior). */
    public VoidAuthAutoLoginService(VoidAuthAccountStore accounts, VoidAuthSessionStore sessions,
            Clock clock, byte[] serverKey) {
        this(accounts, sessions, clock, serverKey, true, true);
    }

    /** Convenience constructor keeping {@code sessoes.piratas} at its default (enabled). */
    public VoidAuthAutoLoginService(VoidAuthAccountStore accounts, VoidAuthSessionStore sessions,
            Clock clock, byte[] serverKey, boolean autoLoginOffline) {
        this(accounts, sessions, clock, serverKey, autoLoginOffline, true);
    }

    public VoidAuthAutoLoginService(VoidAuthAccountStore accounts, VoidAuthSessionStore sessions,
            Clock clock, byte[] serverKey, boolean autoLoginOffline, boolean pirateSessions) {
        if (accounts == null || sessions == null || clock == null || serverKey == null || serverKey.length != 32)
            throw new IllegalArgumentException("Invalid automatic login configuration");
        this.accounts = accounts;
        this.sessions = sessions;
        this.clock = clock;
        this.key = serverKey.clone();
        this.autoLoginOffline = autoLoginOffline;
        this.pirateSessions = pirateSessions;
    }

    /** True while {@code authentication.auto-login-offline} allows the grant (default enabled). */
    public boolean isAutoLoginOffline() {
        return autoLoginOffline;
    }

    /**
     * Enables or disables the persistent grant at runtime (Paper: {@code /voidauth reload}).
     * Disabling never deletes stored grants; it only stops writing new ones and honoring existing
     * ones. Premium/original accounts never use this grant and are unaffected either way.
     */
    public void setAutoLoginOffline(boolean autoLoginOffline) {
        this.autoLoginOffline = autoLoginOffline;
    }

    /** True while {@code sessoes.piratas} allows the persistent offline grant (default enabled). */
    public boolean isPirateSessions() {
        return pirateSessions;
    }

    /**
     * Enables or disables the persistent grant for pirate (offline) accounts at runtime (config key
     * {@code sessoes.piratas}, Paper: {@code /voidauth reload}). Disabling never deletes stored
     * grants; it only stops writing new ones and honoring existing ones. Premium/original accounts
     * never use this grant and are unaffected either way.
     */
    public void setPirateSessions(boolean pirateSessions) {
        this.pirateSessions = pirateSessions;
    }

    /** The persistent offline grant is active only when both switches are on. */
    private boolean pirateSessionsEnabled() {
        return autoLoginOffline && pirateSessions;
    }

    /** Call only after a successful password login or registration. */
    public boolean remember(UUID uuid, String address) throws SQLException {
        var proof = capture(uuid, address);
        return proof.isPresent() && remember(proof.get());
    }

    /**
     * Captures a successful session before the player can disconnect. The proof is bound to the
     * account's current credential tag, so a proof captured before a password change can never
     * re-create the grant afterwards. Fails closed when the account cannot be read.
     */
    public java.util.Optional<@NonNull LoginProof> capture(UUID uuid, String address) {
        var session = sessions.authenticatedSession(uuid, address);
        if (session.isEmpty()) return java.util.Optional.empty();
        final String credentialTag;
        try {
            var account = accounts.find(session.get().accountUuid());
            if (account.isEmpty()) return java.util.Optional.empty();
            credentialTag = tag("credential", account.get().passwordHash());
        } catch (SQLException ex) {
            return java.util.Optional.empty();
        }
        return java.util.Optional.of(new LoginProof(session.get().accountUuid(), normalize(address),
                session.get().identity() == VoidAuthSessionStore.Identity.JAVA_OFFLINE, credentialTag));
    }

    public boolean remember(LoginProof proof) throws SQLException {
        if (proof == null || !pirateSessionsEnabled() || !proof.offline) return false;
        var account = accounts.find(proof.accountUuid);
        if (account.isEmpty()) return false;
        // a proof captured against an older credential must not mint a grant for the new one
        if (!equalsTag(proof.credentialTag(), tag("credential", account.get().passwordHash()))) return false;
        return accounts.rememberTrust(proof.accountUuid, tag("ip", proof.address),
                tag("credential", account.get().passwordHash()),
                clock.millis() + Duration.ofDays(1).toMillis());
    }

    /** Keeps only a keyed tag for the last authenticated IP, for administrative duplicate checks. */
    public boolean recordLoginIp(UUID uuid, String address) throws SQLException {
        var proof = capture(uuid, address);
        return proof.isPresent() && recordLoginIp(proof.get());
    }

    public boolean recordLoginIp(LoginProof proof) throws SQLException {
        return proof != null && accounts.rememberLastIp(proof.accountUuid,
                tag("last-ip", proof.address));
    }

    public java.util.List<String> namesByIp(String address) throws SQLException {
        return accounts.namesByLastIpTag(tag("last-ip", normalize(address)));
    }

    /** Reading this grant never extends its expiry. The platform must still bind a live session. */
    public boolean eligible(UUID uuid, String address) throws SQLException {
        if (!pirateSessionsEnabled()) return false;
        if (!sessions.isPendingOffline(uuid, address)) return false;
        var accountUuid = sessions.accountUuid(uuid);
        if (accountUuid.isEmpty()) return false;
        var grant = accounts.trust(accountUuid.get());
        if (grant.isEmpty() || grant.get().expiresAt() <= clock.millis()) return false;
        var account = accounts.find(accountUuid.get());
        if (account.isEmpty()) return false;
        return equalsTag(grant.get().ipTag(), tag("ip", normalize(address)))
                & equalsTag(grant.get().credentialTag(), tag("credential", account.get().passwordHash()));
    }

    private String tag(String purpose, String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            mac.update(("voidauth-auto-login:" + purpose + ":").getBytes(StandardCharsets.UTF_8));
            byte[] result = mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(result);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Automatic login verification unavailable", ex);
        }
    }

    private static boolean equalsTag(String expected, String actual) {
        return expected != null && MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),
                actual.getBytes(StandardCharsets.US_ASCII));
    }

    private static String normalize(String address) {
        if (address == null || address.isBlank() || address.length() > 64 || address.indexOf(' ') >= 0)
            throw new IllegalArgumentException("Invalid player address");
        return address.toLowerCase(Locale.ROOT);
    }
}
