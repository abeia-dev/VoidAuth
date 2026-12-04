/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.sql.SQLException;
import java.time.Clock;
import java.util.Objects;
import java.util.UUID;

/** Creates passwordless accounts only after the platform has proved a Java online session. */
public final class VoidAuthPremiumAccountService {
    private static final String NO_PASSWORD = "!mojang-verified-only";
    private final VoidAuthAccountStore accounts;
    private final Clock clock;

    public record Resolution(UUID accountUuid, boolean automatic) { }

    public VoidAuthPremiumAccountService(VoidAuthAccountStore accounts, Clock clock) {
        this.accounts = Objects.requireNonNull(accounts);
        this.clock = Objects.requireNonNull(clock);
    }

    public Resolution resolve(UUID verifiedUuid, String name) throws SQLException {
        if (verifiedUuid == null || name == null) throw new IllegalArgumentException("Verified profile required");
        accounts.completeVerifiedPremiumClaim(verifiedUuid, name, clock.millis());
        var linked = accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, verifiedUuid);
        if (linked.isPresent()) return new Resolution(linked.get(), true);

        var existing = accounts.findByName(name);
        if (existing.isPresent()) {
            if (existing.get().uuid().equals(verifiedUuid)
                    && accounts.bindVerifiedIdentity(verifiedUuid,
                            VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, verifiedUuid))
                return new Resolution(verifiedUuid, true);
            // An offline account with this name needs its password before /premium may link it.
            return new Resolution(existing.get().uuid(), false);
        }

        var created = new VoidAuthAccount(verifiedUuid, name, NO_PASSWORD, clock.millis());
        if (accounts.insert(created, VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, verifiedUuid))
            return new Resolution(verifiedUuid, true);
        // Concurrent joins may have created the same profile; never authorize an unrelated account.
        var concurrent = accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, verifiedUuid);
        if (concurrent.isPresent()) return new Resolution(concurrent.get(), true);
        throw new SQLException("Verified account could not be created");
    }
}
