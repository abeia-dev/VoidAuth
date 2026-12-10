package dev.voidauth.core;

import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Resolves the target of an administrative impersonation into an exact account identity.
 *
 * <p>Typed requests ({@code /forcelogin pirata|original|bedrock <nick>}) always use the
 * explicitly requested {@link VoidAuthAccountStore.IdentityKind}. The bare form infers the
 * kind: first from the stored account (an offline-form UUID means a pirata account, even
 * when a premium identity was linked to it later — this is the corrected inference that no
 * longer mistakes an upgraded pirata for an original account), then from a bound premium or
 * bedrock identity, and finally from Mojang evidence when the nickname has no account yet.
 * When the evidence is unavailable the resolution fails closed instead of defaulting to a
 * kind blindly.</p>
 */
public final class VoidAuthImpersonationTargets {
    private final VoidAuthAccountStore accounts;
    private final VoidAuthProfileVerifier verifier;

    /** The impersonation target: the account it belongs to and the UUID the admin must present. */
    public record Target(UUID accountUuid, UUID playerUuid, String name,
            VoidAuthAccountStore.IdentityKind kind) {
        /** True when the ticket grants the passwordless original-account entry. */
        public boolean original() {
            return kind == VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM;
        }
    }

    /**
     * @param accounts account store backing the resolution
     * @param verifier Mojang profile verifier used as bare-form evidence; may be {@code null},
     *                 which disables evidence-based inference (fail closed)
     */
    public VoidAuthImpersonationTargets(VoidAuthAccountStore accounts, VoidAuthProfileVerifier verifier) {
        this.accounts = Objects.requireNonNull(accounts, "accounts");
        this.verifier = verifier;
    }

    /**
     * Maps the typed variant keyword of {@code /forcelogin <type> <nick>}.
     *
     * @param word the first command argument, may be {@code null}
     * @return the requested identity kind, or {@code null} when the word is not a type keyword
     */
    public static VoidAuthAccountStore.IdentityKind parseKind(String word) {
        if (word == null) return null;
        return switch (word.toLowerCase(Locale.ROOT)) {
            case "pirata" -> VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE;
            case "original" -> VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM;
            case "bedrock" -> VoidAuthAccountStore.IdentityKind.BEDROCK;
            default -> null;
        };
    }

    /**
     * Resolves the impersonation target for a nickname.
     *
     * @param name target nickname, already validated by the caller
     * @param explicit identity kind requested by a typed variant, or {@code null} for the bare form
     * @return the target, or {@code null} when the identity kind cannot be resolved (fail closed)
     * @throws SQLException when the account store is unavailable
     */
    public Target resolve(String name, VoidAuthAccountStore.IdentityKind explicit) throws SQLException {
        Optional<VoidAuthAccount> found = accounts.findByName(name);
        return found.isPresent() ? stored(found.get(), explicit) : fromEvidence(name, explicit);
    }

    /** Resolves against the stored account and its bound identities. */
    private Target stored(VoidAuthAccount account, VoidAuthAccountStore.IdentityKind explicit)
            throws SQLException {
        VoidAuthAccountStore.IdentityKind kind = explicit != null ? explicit : inferStoredKind(account);
        if (kind == null) return null;
        return new Target(account.uuid(), playerUuidFor(account, kind), account.name(), kind);
    }

    /**
     * Bare-form inference from the stored account: an offline-form UUID is a pirata account
     * even when a premium identity was linked later; otherwise a bound premium or bedrock
     * identity decides; anything else falls back to Mojang evidence instead of a blind default.
     */
    private VoidAuthAccountStore.IdentityKind inferStoredKind(VoidAuthAccount account) throws SQLException {
        if (account.uuid().equals(offlineUuid(account.name())))
            return VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE;
        if (accounts.findIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, account.uuid()).isPresent())
            return VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM;
        if (accounts.findIdentity(VoidAuthAccountStore.IdentityKind.BEDROCK, account.uuid()).isPresent())
            return VoidAuthAccountStore.IdentityKind.BEDROCK;
        return evidenceKind(account.name());
    }

    /** The UUID the reconnecting admin must present for the requested kind. */
    private UUID playerUuidFor(VoidAuthAccount account, VoidAuthAccountStore.IdentityKind kind)
            throws SQLException {
        return switch (kind) {
            case JAVA_PREMIUM -> accounts
                    .findIdentity(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, account.uuid())
                    .orElse(account.uuid());
            case BEDROCK -> accounts.findIdentity(VoidAuthAccountStore.IdentityKind.BEDROCK, account.uuid())
                    .orElse(account.uuid());
            case ELYBY -> accounts.findIdentity(VoidAuthAccountStore.IdentityKind.ELYBY, account.uuid())
                    .orElse(account.uuid());
            case JAVA_OFFLINE -> offlineUuid(account.name());
        };
    }

    /** Resolves a nickname that has no account yet from Mojang/Floodgate evidence. */
    private Target fromEvidence(String name, VoidAuthAccountStore.IdentityKind explicit) throws SQLException {
        VoidAuthAccountStore.IdentityKind kind = explicit != null ? explicit : evidenceKind(name);
        if (kind == null) return null;
        if (kind == VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM) {
            // An original target without an account needs the verified Mojang profile, both as
            // the account reference and as the UUID the admin presents on rejoin.
            if (verifier == null) return null;
            var profile = verifier.lookup(name);
            if (profile == null || profile.status() != VoidAuthProfileVerifier.Status.PREMIUM
                    || profile.uuid() == null || profile.name() == null
                    || !profile.name().equalsIgnoreCase(name)) return null;
            return new Target(profile.uuid(), profile.uuid(), name, kind);
        }
        if (kind == VoidAuthAccountStore.IdentityKind.BEDROCK) {
            // Without a Floodgate UUID there is no bedrock identity to present for a nickname
            // that was never registered, so a bedrock target always needs a stored account.
            return null;
        }
        return new Target(offlineUuid(name), offlineUuid(name), name, kind);
    }

    /** Mojang evidence for a nickname; {@code null} when unavailable (never a blind default). */
    private VoidAuthAccountStore.IdentityKind evidenceKind(String name) {
        if (verifier == null) return null;
        var profile = verifier.lookup(name);
        if (profile == null) return null;
        if (profile.status() == VoidAuthProfileVerifier.Status.PREMIUM
                && profile.uuid() != null && profile.name() != null
                && profile.name().equalsIgnoreCase(name))
            return VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM;
        if (profile.status() == VoidAuthProfileVerifier.Status.OFFLINE)
            return VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE;
        return null;
    }

    /** The offline-form UUID a Java client presents for a nickname. */
    public static UUID offlineUuid(String name) {
        return UUID.nameUUIDFromBytes(("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8));
    }
}
