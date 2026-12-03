/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;

/** Fail-closed admission for an offline-only server. Call from an async login hook. */
public final class VoidAuthOfflineAdmission {
    public enum Decision { ALLOW, PREMIUM_NAME, NAME_RESERVED, UNAVAILABLE }

    private final VoidAuthAccountStore accounts;
    private final VoidAuthProfileVerifier verifier;

    public VoidAuthOfflineAdmission(VoidAuthAccountStore accounts, VoidAuthProfileVerifier verifier) {
        this.accounts = Objects.requireNonNull(accounts);
        this.verifier = Objects.requireNonNull(verifier);
    }

    public Decision check(String name, UUID offlineUuid) throws SQLException {
        if (name == null || offlineUuid == null) return Decision.UNAVAILABLE;
        var profile = verifier.lookup(name);
        if (profile == null || profile.status() == null) return Decision.UNAVAILABLE;
        if (profile.status() == VoidAuthProfileVerifier.Status.PREMIUM) return Decision.PREMIUM_NAME;
        if (profile.status() != VoidAuthProfileVerifier.Status.OFFLINE) return Decision.UNAVAILABLE;
        var existing = accounts.findByName(name);
        return existing.isPresent() && (!existing.get().name().equals(name)
                || !existing.get().uuid().equals(offlineUuid)) ? Decision.NAME_RESERVED : Decision.ALLOW;
    }
}
