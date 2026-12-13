package dev.voidauth.core;

import java.sql.SQLException;
import java.time.Clock;
import java.util.Arrays;
import java.util.Optional;
import java.util.UUID;

/**
 * Lets an authenticated player change the authentication form (pirata, Mojang or
 * Ely.by) of their own account, in every direction.
 *
 * <p>Security rules enforced here, before any store mutation:</p>
 * <ul>
 *   <li>Switching to the offline form requires the current password when the
 *       account has one, so an IP-trusted auto-login session alone is never
 *       enough to downgrade an account. Passwordless (verified-auto) accounts
 *       must choose a new password that satisfies the server policy.</li>
 *   <li>Switching to Mojang/Ely.by takes an already-proved external identity:
 *       either the live verified session (immediate) or a staged claim that only
 *       completes when the platform proves that identity in a later login
 *       handshake. A bare nickname lookup never switches anything by itself.</li>
 *   <li>An external identity bound to a different account always fails and
 *       leaves every account unchanged.</li>
 * </ul>
 *
 * <p>Callers must additionally require a live authenticated session for the
 * account being switched; this service never authorizes by nickname alone.</p>
 */
public final class VoidAuthAuthKindSwitchService {
    public enum Result { SUCCESS, ALREADY, WRONG_PASSWORD, INVALID_PASSWORD, NOT_FOUND, CONFLICT }

    /** Hash stored for passwordless verified-auto accounts (see the premium resolver). */
    private static final String NO_PASSWORD_HASH = "!mojang-verified-only";

    private final VoidAuthAccountStore accounts;
    private final VoidAuthPasswordStorage passwords;
    private final VoidAuthPasswordPolicy policy;
    private final Clock clock;

    public VoidAuthAuthKindSwitchService(VoidAuthAccountStore accounts,
            VoidAuthPasswordStorage passwords, Clock clock) {
        this(accounts, passwords, VoidAuthPasswordPolicy.defaults(), clock);
    }

    public VoidAuthAuthKindSwitchService(VoidAuthAccountStore accounts,
            VoidAuthPasswordStorage passwords, VoidAuthPasswordPolicy policy, Clock clock) {
        this.accounts = accounts;
        this.passwords = passwords;
        this.policy = policy;
        this.clock = clock;
    }

    /**
     * The account's effective authentication form: the kind carrying the
     * automatic-login grant when one is enabled, otherwise the bound Java
     * identity (pirata accounts keep reporting pirata even after a later link
     * exists without the grant).
     */
    public Optional<VoidAuthAccountStore.IdentityKind> currentKind(UUID accountUuid)
            throws SQLException {
        if (accountUuid == null) return Optional.empty();
        var account = accounts.find(accountUuid);
        if (account.isEmpty()) return Optional.empty();
        boolean premiumAuto = accounts.premiumAutoEnabled(accountUuid);
        boolean hasPremium = accounts.findIdentity(
                VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, accountUuid).isPresent();
        boolean hasElyby = accounts.findIdentity(
                VoidAuthAccountStore.IdentityKind.ELYBY, accountUuid).isPresent();
        boolean hasOffline = accounts.findIdentity(
                VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, accountUuid).isPresent()
                || accountUuid.equals(offlineUuid(account.get().name()));
        VoidAuthAccountStore.IdentityKind kind;
        if (premiumAuto && hasPremium) kind = VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM;
        else if (premiumAuto && hasElyby) kind = VoidAuthAccountStore.IdentityKind.ELYBY;
        else if (hasOffline) kind = VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE;
        else if (hasPremium) kind = VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM;
        else if (hasElyby) kind = VoidAuthAccountStore.IdentityKind.ELYBY;
        else kind = VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE;
        return Optional.of(kind);
    }

    /** True when the account carries a usable password (not a verified-auto placeholder). */
    public boolean hasPassword(VoidAuthAccount account) {
        if (account == null) return false;
        String hash = account.passwordHash();
        return !VoidAuthAccountStore.UNREGISTERED_HASH.equals(hash)
                && !NO_PASSWORD_HASH.equals(hash);
    }

    /**
     * Switches to the offline form. Accounts with a password must prove it via
     * {@code currentPassword} (the confirmation/new-password arguments are
     * ignored); passwordless accounts must supply a policy-valid new password
     * twice.
     */
    public Result switchToOffline(UUID accountUuid, char[] currentPassword,
            char[] newPassword, char[] confirmation) throws SQLException {
        if (accountUuid == null) return Result.NOT_FOUND;
        var account = accounts.find(accountUuid);
        if (account.isEmpty()) return Result.NOT_FOUND;
        VoidAuthAccount current = account.get();
        if (currentKind(accountUuid)
                .filter(kind -> kind == VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE)
                .isPresent() && hasPassword(current)) {
            return Result.ALREADY;
        }
        String hashToStore;
        if (hasPassword(current)) {
            if (currentPassword == null
                    || !(passwords.verify(currentPassword, current.passwordHash())
                            || VoidAuthLegacyHash.verify(currentPassword, current.passwordHash()))) {
                return Result.WRONG_PASSWORD;
            }
            // Keep the proved password; transparently upgrade legacy hashes.
            hashToStore = VoidAuthLegacyHash.needsRehash(current.passwordHash(), passwords)
                    ? passwords.hash(currentPassword)
                    : current.passwordHash();
        } else {
            if (!validNewPassword(newPassword, confirmation, current.name())) {
                return Result.INVALID_PASSWORD;
            }
            hashToStore = passwords.hash(newPassword);
        }
        UUID offlineUuid = offlineUuid(current.name());
        return accounts.switchToOfflineIdentity(accountUuid, offlineUuid, hashToStore)
                ? Result.SUCCESS : Result.CONFLICT;
    }

    /**
     * Immediate switch to a verified form whose identity the platform already
     * proved on this connection (Mojang or Ely.by session).
     */
    public Result switchToVerified(UUID accountUuid,
            VoidAuthAccountStore.IdentityKind kind, UUID externalUuid) throws SQLException {
        if (accountUuid == null || externalUuid == null) return Result.NOT_FOUND;
        if (kind != VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM
                && kind != VoidAuthAccountStore.IdentityKind.ELYBY) return Result.CONFLICT;
        if (accounts.find(accountUuid).isEmpty()) return Result.NOT_FOUND;
        if (currentKind(accountUuid).filter(kind::equals).isPresent()
                && accounts.findIdentity(kind, accountUuid)
                        .filter(externalUuid::equals).isPresent()) {
            return Result.ALREADY;
        }
        return accounts.switchToVerifiedIdentity(accountUuid, kind, externalUuid)
                ? Result.SUCCESS : Result.CONFLICT;
    }

    /**
     * Stages a verified-form switch to be completed by the first login proved
     * against that provider. Staging alone changes nothing.
     */
    public Result stageVerified(UUID accountUuid,
            VoidAuthAccountStore.IdentityKind kind, UUID externalUuid, long expiresAt)
            throws SQLException {
        if (accountUuid == null || externalUuid == null) return Result.NOT_FOUND;
        if (kind != VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM
                && kind != VoidAuthAccountStore.IdentityKind.ELYBY) return Result.CONFLICT;
        var account = accounts.find(accountUuid);
        if (account.isEmpty()) return Result.NOT_FOUND;
        if (currentKind(accountUuid).filter(kind::equals).isPresent()
                && accounts.findIdentity(kind, accountUuid)
                        .filter(externalUuid::equals).isPresent()) {
            return Result.ALREADY;
        }
        return accounts.stageAuthSwitchClaim(
                accountUuid, kind.name(), externalUuid, account.get().name(), expiresAt)
                ? Result.SUCCESS : Result.CONFLICT;
    }

    private boolean validNewPassword(char[] password, char[] confirmation, String name) {
        return password != null && confirmation != null && policy.accepts(password)
                && Arrays.equals(password, confirmation) && !equalsIgnoreCase(password, name);
    }

    private static boolean equalsIgnoreCase(char[] password, String name) {
        if (password.length != name.length()) return false;
        for (int i = 0; i < password.length; i++)
            if (Character.toLowerCase(password[i]) != Character.toLowerCase(name.charAt(i))) return false;
        return true;
    }

    static UUID offlineUuid(String name) {
        return VoidAuthImpersonationTargets.offlineUuid(name);
    }

    /** Expiry used for staged switches (10 minutes, like the linking claims). */
    public long stagedExpiry() {
        return clock.millis() + java.time.Duration.ofMinutes(10).toMillis();
    }
}
