package dev.voidauth.core;

import java.sql.SQLException;
import java.time.Clock;
import java.util.Arrays;
import java.util.UUID;

/** Performs account operations after a platform adapter has verified player identity. */
public final class VoidAuthAuthService {
    public enum Result { SUCCESS, ALREADY_REGISTERED, NOT_REGISTERED, INVALID_PASSWORD, INVALID_NAME,
        /** The account changed while the operation ran; the caller may retry. */
        CONFLICT, UNAVAILABLE }

    private final VoidAuthAccountStore accounts;
    private final VoidAuthPasswordStorage passwords;
    private final Clock clock;
    private final VoidAuthPasswordPolicy policy;

    public VoidAuthAuthService(VoidAuthAccountStore accounts, VoidAuthPasswordStorage passwords, Clock clock) {
        this(accounts, passwords, clock, VoidAuthPasswordPolicy.defaults());
    }

    public VoidAuthAuthService(VoidAuthAccountStore accounts, VoidAuthPasswordStorage passwords, Clock clock,
            VoidAuthPasswordPolicy policy) {
        this.accounts = accounts;
        this.passwords = passwords;
        this.clock = clock;
        this.policy = policy;
    }

    public Result register(UUID uuid, String name, char[] password, char[] confirmation) throws SQLException {
        return register(uuid, name, password, confirmation, VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM);
    }

    public Result register(UUID uuid, String name, char[] password, char[] confirmation,
            VoidAuthAccountStore.IdentityKind verifiedIdentity) throws SQLException {
        if (uuid == null || !validName(name)) return Result.INVALID_NAME;
        if (verifiedIdentity == null) return Result.INVALID_NAME;
        if (!validNewPassword(password, confirmation, name)) return Result.INVALID_PASSWORD;
        var existing = accounts.find(uuid);
        if (existing.isPresent()) {
            if (!existing.get().passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH)
                    || !existing.get().name().equalsIgnoreCase(name)) return Result.ALREADY_REGISTERED;
            return accounts.updateHash(uuid, VoidAuthAccountStore.UNREGISTERED_HASH, passwords.hash(password))
                    ? Result.SUCCESS : Result.ALREADY_REGISTERED;
        }
        String hash = passwords.hash(password);
        return accounts.insert(new VoidAuthAccount(uuid, name, hash, clock.millis()), verifiedIdentity, uuid)
                ? Result.SUCCESS : Result.ALREADY_REGISTERED;
    }

    public Result login(UUID uuid, char[] password) throws SQLException {
        if (uuid == null) return Result.NOT_REGISTERED;
        var account = accounts.find(uuid);
        if (account.isEmpty()) return Result.NOT_REGISTERED;
        VoidAuthAccount current = account.get();
        // Imported accounts still carry their legacy hash (bcrypt, unsalted SHA, crypt(3)...):
        // it verifies once and the account is then upgraded to Argon2id below.
        if (!passwords.verify(password, current.passwordHash())
                && !VoidAuthLegacyHash.verify(password, current.passwordHash())) {
            return Result.INVALID_PASSWORD;
        }
        if (VoidAuthLegacyHash.needsRehash(current.passwordHash(), passwords)) {
            if (!accounts.updateHash(uuid, current.passwordHash(), passwords.hash(password))) {
                var latest = accounts.find(uuid);
                if (latest.isEmpty()) return Result.NOT_REGISTERED;
                String now = latest.get().passwordHash();
                return passwords.verify(password, now) || VoidAuthLegacyHash.verify(password, now)
                        ? Result.SUCCESS : Result.INVALID_PASSWORD;
            }
        }
        return Result.SUCCESS;
    }

    public Result changePassword(UUID uuid, char[] currentPassword, char[] newPassword,
            char[] confirmation) throws SQLException {
        if (uuid == null) return Result.NOT_REGISTERED;
        var account = accounts.find(uuid);
        if (account.isEmpty()) return Result.NOT_REGISTERED;
        VoidAuthAccount current = account.get();
        if (!passwords.verify(currentPassword, current.passwordHash())) return Result.INVALID_PASSWORD;
        if (!validNewPassword(newPassword, confirmation, current.name())
                || Arrays.equals(currentPassword, newPassword)) return Result.INVALID_PASSWORD;
        return accounts.updateHash(uuid, current.passwordHash(), passwords.hash(newPassword))
                ? Result.SUCCESS : Result.INVALID_PASSWORD;
    }

    /**
     * Administrative password replacement that never asks for the current password. The new password must
     * satisfy the same policy as a player password, and the stored automatic-login grant is revoked with the
     * hash update. Callers must resolve the account name before using this method.
     */
    public Result adminSetPassword(UUID uuid, char[] newPassword) throws SQLException {
        if (uuid == null || newPassword == null) return Result.NOT_REGISTERED;
        var account = accounts.find(uuid);
        if (account.isEmpty()) return Result.NOT_REGISTERED;
        VoidAuthAccount current = account.get();
        if (!validNewPassword(newPassword, newPassword, current.name())
                || passwords.verify(newPassword, current.passwordHash())) return Result.INVALID_PASSWORD;
        return accounts.updateHash(uuid, current.passwordHash(), passwords.hash(newPassword))
                ? Result.SUCCESS : Result.CONFLICT;
    }

    public Result unregister(UUID uuid, char[] password, char[] confirmation) throws SQLException {
        if (uuid == null) return Result.NOT_REGISTERED;
        var account = accounts.find(uuid);
        if (account.isEmpty()) return Result.NOT_REGISTERED;
        if (password == null || confirmation == null || !Arrays.equals(password, confirmation)
                || !passwords.verify(password, account.get().passwordHash())) return Result.INVALID_PASSWORD;
        return accounts.delete(uuid, account.get().passwordHash()) ? Result.SUCCESS : Result.INVALID_PASSWORD;
    }

    private boolean validNewPassword(char[] password, char[] confirmation, String name) {
        return policy.accepts(password) && confirmation != null
                && Arrays.equals(password, confirmation) && !equalsIgnoreCase(password, name);
    }

    private static boolean validName(String name) {
        return name != null && name.matches("[A-Za-z0-9_]{3,16}");
    }

    private static boolean equalsIgnoreCase(char[] password, String name) {
        if (password.length != name.length()) return false;
        for (int i = 0; i < password.length; i++) {
            if (Character.toLowerCase(password[i]) != Character.toLowerCase(name.charAt(i))) return false;
        }
        return true;
    }
}
