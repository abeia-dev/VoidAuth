package dev.voidauth.core;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Enrollment requires a live login; recovery changes a password but never logs a player in. */
public final class VoidAuthRecoveryService {
    public enum Result { SUCCESS, NOT_AUTHENTICATED, NO_PENDING_SETUP, INVALID_CODE, INVALID_PASSWORD, BUSY }
    public record Enrollment(String secret, String uri) {
        @Override public String toString() { return "VoidAuth recovery enrollment [redacted]"; }
    }
    private record Pending(byte[] secret, long expiresAt) { }

    private final VoidAuthAccountStore accounts;
    private final VoidAuthSessionStore sessions;
    private final VoidAuthPasswordStorage passwords;
    private final VoidAuthPasswordPolicy policy;
    private final VoidAuthRecoveryCrypto crypto;
    private final VoidAuthRateLimiter limiter;
    private final Clock clock;
    private final SecureRandom random;
    private final ConcurrentHashMap<UUID, Pending> pending = new ConcurrentHashMap<>();
    private final Set<UUID> busy = ConcurrentHashMap.newKeySet();

    public VoidAuthRecoveryService(VoidAuthAccountStore accounts, VoidAuthSessionStore sessions,
            VoidAuthPasswordStorage passwords, VoidAuthPasswordPolicy policy,
            VoidAuthRecoveryCrypto crypto, Clock clock, SecureRandom random) {
        this.accounts = accounts;
        this.sessions = sessions;
        this.passwords = passwords;
        this.policy = policy;
        this.crypto = crypto;
        this.clock = clock;
        this.random = random;
        this.limiter = new VoidAuthRateLimiter(clock, Duration.ofMinutes(5), Duration.ofMinutes(1), 5);
    }

    public Optional<Enrollment> beginEnrollment(UUID uuid) throws SQLException {
        if (!sessions.isAuthenticated(uuid) || busy.contains(uuid)) return Optional.empty();
        var accountUuid = sessions.accountUuid(uuid);
        if (accountUuid.isEmpty()) return Optional.empty();
        var account = accounts.find(accountUuid.get());
        if (account.isEmpty()) return Optional.empty();
        byte[] secret = VoidAuthTotp.generateSecret(random);
        Pending previous = pending.put(uuid, new Pending(secret, clock.millis() + Duration.ofMinutes(5).toMillis()));
        if (previous != null) Arrays.fill(previous.secret(), (byte) 0);
        String encoded = VoidAuthTotp.encodeSecret(secret);
        String name = account.get().name();
        String label = "VoidAuth:" + name;
        return Optional.<Enrollment>of(new Enrollment(encoded,
                "otpauth://totp/" + label + "?secret=" + encoded + "&issuer=VoidAuth&algorithm=SHA1&digits=6&period=30"));
    }

    public Result confirmEnrollment(UUID uuid, char[] code, String address)
            throws SQLException, GeneralSecurityException {
        if (!sessions.isAuthenticated(uuid)) return Result.NOT_AUTHENTICATED;
        UUID accountUuid = sessions.accountUuid(uuid).orElse(null);
        if (accountUuid == null) return Result.NOT_AUTHENTICATED;
        if (!busy.add(uuid)) return Result.BUSY;
        try {
            Pending setup = pending.get(uuid);
            if (setup == null || setup.expiresAt() <= clock.millis()) {
                if (setup != null && pending.remove(uuid, setup)) Arrays.fill(setup.secret(), (byte) 0);
                return Result.NO_PENDING_SETUP;
            }
            String key = accountUuid.toString();
            if (!limiter.retryAfter(key, address).isZero()) return Result.INVALID_CODE;
            long counter = VoidAuthTotp.matchCounter(setup.secret(), code, clock.instant().getEpochSecond(), -1);
            if (counter < 0) {
                limiter.failure(key, address);
                return Result.INVALID_CODE;
            }
            boolean saved = accounts.saveRecovery(accountUuid,
                    crypto.encrypt(accountUuid, setup.secret()), counter);
            if (!saved) return Result.NO_PENDING_SETUP;
            limiter.success(key, address);
            if (pending.remove(uuid, setup)) Arrays.fill(setup.secret(), (byte) 0);
            return Result.SUCCESS;
        } finally {
            busy.remove(uuid);
        }
    }

    /**
     * Cancels a pending enrollment, destroying its secret without registering anything.
     *
     * <p>The guard is shared with {@link #confirmEnrollment} so a confirmation that is
     * already running is never interrupted by a concurrent cancel.</p>
     *
     * @return {@link Result#SUCCESS} when a pending setup was cancelled,
     *         {@link Result#NO_PENDING_SETUP} when nothing was pending and
     *         {@link Result#BUSY} while a confirmation or recovery runs concurrently
     */
    public Result cancelEnrollment(UUID uuid) {
        if (!busy.add(uuid)) return Result.BUSY;
        try {
            Pending setup = pending.remove(uuid);
            if (setup == null) return Result.NO_PENDING_SETUP;
            Arrays.fill(setup.secret(), (byte) 0);
            return Result.SUCCESS;
        } finally {
            busy.remove(uuid);
        }
    }

    /** Reports whether an enrollment is still waiting for confirmation. */
    public boolean hasPendingEnrollment(UUID uuid) {
        Pending setup = pending.get(uuid);
        return setup != null && setup.expiresAt() > clock.millis();
    }

    public Result recover(UUID uuid, char[] code, char[] newPassword, char[] confirmation, String address)
            throws SQLException, GeneralSecurityException {
        UUID accountUuid = sessions.accountUuid(uuid).orElse(null);
        if (accountUuid == null) return Result.INVALID_CODE;
        if (!busy.add(uuid)) return Result.BUSY;
        try {
            String key = accountUuid.toString();
            if (!limiter.retryAfter(key, address).isZero()) return Result.INVALID_CODE;
            var account = accounts.find(accountUuid);
            var enrollment = accounts.recovery(accountUuid);
            if (account.isEmpty() || enrollment.isEmpty()) {
                limiter.failure(key, address);
                return Result.INVALID_CODE;
            }
            byte[] secret = crypto.decrypt(accountUuid, enrollment.get().secretCipher());
            long counter;
            try {
                counter = VoidAuthTotp.matchCounter(secret, code, clock.instant().getEpochSecond(),
                        enrollment.get().lastCounter());
            } finally {
                Arrays.fill(secret, (byte) 0);
            }
            if (counter < 0) {
                limiter.failure(key, address);
                return Result.INVALID_CODE;
            }
            String name = account.get().name();
            if (!policy.accepts(newPassword) || confirmation == null
                    || !Arrays.equals(newPassword, confirmation) || equalsIgnoreCase(newPassword, name)
                    || passwords.verify(newPassword, account.get().passwordHash())) return Result.INVALID_PASSWORD;
            String hash = passwords.hash(newPassword);
            if (!accounts.recoverPassword(accountUuid, enrollment.get().lastCounter(), counter,
                    account.get().passwordHash(), hash)) return Result.INVALID_CODE;
            limiter.success(key, address);
            return Result.SUCCESS;
        } finally {
            busy.remove(uuid);
        }
    }

    private static boolean equalsIgnoreCase(char[] password, String name) {
        if (password.length != name.length()) return false;
        for (int i = 0; i < password.length; i++)
            if (Character.toLowerCase(password[i]) != Character.toLowerCase(name.charAt(i))) return false;
        return true;
    }
}
