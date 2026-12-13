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
            if (existing.get().uuid().equals(verifiedUuid)
                    && accounts.bindVerifiedIdentity(verifiedUuid, identityKind, verifiedUuid))
                return new Resolution(verifiedUuid, true);
            // An offline account with this name needs its password before /premium may link it.
            return new Resolution(existing.get().uuid(), false);
        }

        var created = new VoidAuthAccount(verifiedUuid, name, NO_PASSWORD, clock.millis());
        if (accounts.insert(created, identityKind, verifiedUuid))
            return new Resolution(verifiedUuid, true);
        // Concurrent joins may have created the same profile; never authorize an unrelated account.
        var concurrent = accounts.resolveIdentity(identityKind, verifiedUuid);
        if (concurrent.isPresent()) return new Resolution(concurrent.get(), true);
        throw new SQLException("Verified account could not be created");
    }
}
