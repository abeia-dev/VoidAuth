/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Coordinates identity checks; a password session starts only after identity approval. */
public final class VoidAuthIdentityCoordinator {
    public enum Decision { OFFLINE_READY, PREMIUM_CHALLENGE, VERIFIED, DENIED, UNAVAILABLE }
    public record Start(Decision decision, UUID accountUuid, byte[] publicKey, byte[] verifyToken) { }
    private record Pending(String name, String address, UUID accountUuid, VoidAuthLoginChallenge challenge) { }

    private final VoidAuthProfileVerifier verifier;
    private final VoidAuthSessionStore sessions;
    private final Clock clock;
    private final Map<UUID, Pending> pending = new ConcurrentHashMap<>();

    public VoidAuthIdentityCoordinator(VoidAuthProfileVerifier verifier, VoidAuthSessionStore sessions, Clock clock) {
        this.verifier = Objects.requireNonNull(verifier);
        this.sessions = Objects.requireNonNull(sessions);
        this.clock = Objects.requireNonNull(clock);
    }

    public Start startJava(UUID connectionId, String name, String address) {
        Objects.requireNonNull(connectionId);
        Objects.requireNonNull(address);
        pending.remove(connectionId);
        if (name == null || !name.matches("[A-Za-z0-9_]{3,16}")) return denied();
        VoidAuthProfileVerifier.Result lookup = verifier.lookup(name);
        if (lookup.status() == VoidAuthProfileVerifier.Status.UNAVAILABLE) {
            return new Start(Decision.UNAVAILABLE, null, null, null);
        }
        if (lookup.status() == VoidAuthProfileVerifier.Status.OFFLINE) {
            UUID uuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8));
            sessions.begin(uuid, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE);
            return new Start(Decision.OFFLINE_READY, uuid, null, null);
        }
        if (lookup.status() != VoidAuthProfileVerifier.Status.PREMIUM || lookup.uuid() == null
                || lookup.name() == null || !lookup.name().equalsIgnoreCase(name)) return denied();
        try {
            VoidAuthLoginChallenge challenge = new VoidAuthLoginChallenge(clock);
            pending.put(connectionId, new Pending(name, address, lookup.uuid(), challenge));
            return new Start(Decision.PREMIUM_CHALLENGE, lookup.uuid(),
                    challenge.publicKey(), challenge.verifyToken());
        } catch (GeneralSecurityException ex) {
            return new Start(Decision.UNAVAILABLE, null, null, null);
        }
    }

    public Decision finishPremium(UUID connectionId, byte[] encryptedSecret, byte[] encryptedToken) {
        Pending entry = pending.remove(connectionId);
        if (entry == null) return Decision.DENIED;
        VoidAuthProfileVerifier.Result checked = entry.challenge.verifyResponse(encryptedSecret,
                encryptedToken, entry.name, entry.accountUuid, verifier);
        if (checked.status() == VoidAuthProfileVerifier.Status.UNAVAILABLE) return Decision.UNAVAILABLE;
        if (checked.status() != VoidAuthProfileVerifier.Status.VERIFIED
                || !entry.accountUuid.equals(checked.uuid()) || checked.name() == null
                || !entry.name.equalsIgnoreCase(checked.name())) return Decision.DENIED;
        sessions.begin(entry.accountUuid, entry.address, VoidAuthSessionStore.Identity.JAVA_PREMIUM);
        return Decision.VERIFIED;
    }

    public void cancel(UUID connectionId) { pending.remove(connectionId); }
    private static Start denied() { return new Start(Decision.DENIED, null, null, null); }
}
