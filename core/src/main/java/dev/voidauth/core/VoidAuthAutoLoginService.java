/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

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

/** An offline player's password login grants at most 24 hours for one account and IP. */
public final class VoidAuthAutoLoginService {
    public static final class LoginProof {
        private final UUID accountUuid;
        private final String address;
        private final boolean offline;

        private LoginProof(UUID accountUuid, String address, boolean offline) {
            this.accountUuid = accountUuid;
            this.address = address;
            this.offline = offline;
        }
    }

    private final VoidAuthAccountStore accounts;
    private final VoidAuthSessionStore sessions;
    private final Clock clock;
    private final byte[] key;

    public VoidAuthAutoLoginService(VoidAuthAccountStore accounts, VoidAuthSessionStore sessions,
            Clock clock, byte[] serverKey) {
        if (accounts == null || sessions == null || clock == null || serverKey == null || serverKey.length != 32)
            throw new IllegalArgumentException("Invalid automatic login configuration");
        this.accounts = accounts;
        this.sessions = sessions;
        this.clock = clock;
        this.key = serverKey.clone();
    }

    /** Call only after a successful password login or registration. */
    public boolean remember(UUID uuid, String address) throws SQLException {
        var proof = capture(uuid, address);
        return proof.isPresent() && remember(proof.get());
    }

    /** Captures a successful session before the player can disconnect. */
    public java.util.Optional<LoginProof> capture(UUID uuid, String address) {
        return sessions.authenticatedSession(uuid, address).map(session ->
                new LoginProof(session.accountUuid(), normalize(address),
                        session.identity() == VoidAuthSessionStore.Identity.JAVA_OFFLINE));
    }

    public boolean remember(LoginProof proof) throws SQLException {
        if (proof == null || !proof.offline) return false;
        var account = accounts.find(proof.accountUuid);
        if (account.isEmpty()) return false;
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
