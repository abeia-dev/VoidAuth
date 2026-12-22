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
        if (existing.isEmpty()) return Decision.ALLOW;
        var account = existing.get();
        if (!account.name().equals(name)) return Decision.NAME_RESERVED;
        // First-login anti-conflict: a nickname first established by a verified
        // account (Mojang/Ely.by) can never be taken over by an offline login,
        // even with the canonical offline UUID derived from the name itself.
        if (accounts.hasForeignJavaForm(account.uuid(),
                VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE.name()))
            return Decision.NAME_RESERVED;
        var boundId = accounts.findIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, account.uuid());
        return boundId.orElse(account.uuid()).equals(offlineUuid) ? Decision.ALLOW : Decision.NAME_RESERVED;
    }
}
