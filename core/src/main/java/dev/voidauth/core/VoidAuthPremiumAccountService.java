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

    /**
     * A registered account can still be entered with its password; an unregistered
     * or passwordless-verified placeholder cannot be claimed by password at all,
     * so a foreign proved identity there is a hard disconnect, not a prompt.
     */
    private boolean hasUsablePassword(VoidAuthAccount account) {
        String hash = account.passwordHash();
        return hash != null && !hash.isBlank()
                && !VoidAuthAccountStore.UNREGISTERED_HASH.equals(hash)
                && !NO_PASSWORD.equals(hash);
    }

    public VoidAuthPremiumAccountService(VoidAuthAccountStore accounts, Clock clock) {
        this.accounts = Objects.requireNonNull(accounts);
        this.clock = Objects.requireNonNull(clock);
    }

    public Resolution resolve(UUID verifiedUuid, String name) throws SQLException {
        return resolve(verifiedUuid, name, VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name());
    }

    /**
     * Same as {@link #resolve(UUID, String)} but records the proven identity under the given
     * kind: {@code JAVA_PREMIUM} for Mojang proofs, {@link VoidAuthAccountStore#KIND_ELYBY} for
     * proofs verified against the Ely.by session server. Call only after the platform has
     * cryptographically verified the external identity in the login handshake.
     */
    public Resolution resolve(UUID verifiedUuid, String name, String identityKind) throws SQLException {
        if (verifiedUuid == null || name == null) throw new IllegalArgumentException("Verified profile required");
        if (identityKind == null || identityKind.isBlank()) throw new IllegalArgumentException("Identity kind required");
        // A staged authentication-form switch wins over plain linking: completing it
        // replaces the account's other Java identities with the proved one.
        if (VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name().equals(identityKind)
                || VoidAuthAccountStore.KIND_ELYBY.equals(identityKind))
            accounts.completeVerifiedAuthSwitch(identityKind, verifiedUuid, name, clock.millis());
        if (VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name().equals(identityKind))
            // Staged /premium claims are a Mojang-only linking flow.
            accounts.completeVerifiedPremiumClaim(verifiedUuid, name, clock.millis());
        else if (VoidAuthAccountStore.KIND_ELYBY.equals(identityKind))
            // Staged /elyby claims complete here on the first verified Ely.by login.
            accounts.completeVerifiedElyClaim(verifiedUuid, name, clock.millis());
        var linked = accounts.resolveIdentity(identityKind, verifiedUuid);
        if (linked.isPresent()) return new Resolution(linked.get(), true);

        var existing = accounts.findByName(name);
        if (existing.isPresent()) {
            UUID owner = existing.get().uuid();
            if (owner.equals(verifiedUuid)
                    && accounts.bindVerifiedIdentity(verifiedUuid, identityKind, verifiedUuid))
                return new Resolution(verifiedUuid, true);
            // First-login anti-conflict: the nickname was first established by a
            // pirata account (or a verified account of the other family) and this
            // proved identity is not the holder's own staged link/switch (those
            // completed above and already bound). Deny the join outright instead
            // of handing out a password prompt for someone else's account.
            if (accounts.hasForeignJavaForm(owner, identityKind)
                    && hasUsablePassword(existing.get()))
                throw new VoidAuthAccountStore.FirstFormConflictException(
                        "Nickname already belongs to a first-form account");
            // Same verified family (Mojang/Ely.by) or an account without a fixed
            // Java form yet: the holder still has to prove ownership with the
            // account password before /premium may link this identity.
            return new Resolution(owner, false);
        }

        var created = new VoidAuthAccount(verifiedUuid, name, NO_PASSWORD, clock.millis());
        if (accounts.insert(created, identityKind, verifiedUuid))
            return new Resolution(verifiedUuid, true);
        // Concurrent joins may have created the same profile; never authorize an unrelated account.
        var concurrent = accounts.resolveIdentity(identityKind, verifiedUuid);
        if (concurrent.isPresent()) return new Resolution(concurrent.get(), true);
        // A concurrent first login from the other family took the nickname.
        var raced = accounts.findByName(name);
        if (raced.isPresent() && accounts.hasForeignJavaForm(raced.get().uuid(), identityKind))
            throw new VoidAuthAccountStore.FirstFormConflictException(
                    "Nickname already belongs to a first-form account");
        throw new SQLException("Verified account could not be created");
    }
}
