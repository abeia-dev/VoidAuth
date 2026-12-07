package dev.voidauth.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Anti-abuse checks executed before a player is allowed to join.
 *
 * <p>Two independent protections live here:</p>
 * <ul>
 *   <li><b>Account limit</b> — an address may not create more than the configured number of
 *       accounts. Returning players that already own an account are never affected.</li>
 *   <li><b>Burst detection</b> — several new accounts created by the same address inside a short
 *       window look like an automated registration run, so the console is warned and the same
 *       policy of the account limit is applied.</li>
 * </ul>
 *
 * <p>The address is never stored in clear text: it is reduced to a keyed tag with
 * {@code HmacSHA256}, so the database only holds values that cannot be turned back into an
 * address. The tag uses its own purpose prefix, therefore it never collides with the tags used
 * by the automatic login service.</p>
 *
 * <p>Every failure is fail-open: a database problem produces a warning and the connection is
 * allowed, because an anti-abuse check must never lock the whole server out.</p>
 */
public final class VoidAuthAntiAbuseService {
    private static final String TAG_PREFIX = "voidauth-anti-abuse:account:";

    /** Result of a check. */
    public enum Action {
        /** Nothing was detected. */
        ALLOW,
        /** Something was detected but the configuration only asks for a warning. */
        WARN,
        /** Something was detected and the configuration asks for a block. */
        BLOCK
    }

    /** Outcome of a check, with the numbers that produced it. */
    public record Decision(Action action, String reason, int accountCount, int burstCount) {
        public boolean blocked() {
            return action == Action.BLOCK;
        }

        public boolean warned() {
            return action == Action.WARN;
        }
    }

    private final VoidAuthAntiAbuseStore store;
    private final VoidAuthAntiAbuseConfig config;
    private final Clock clock;
    private final byte[] key;
    private final System.Logger logger;
    private final VoidAuthMessageResolver console;

    public VoidAuthAntiAbuseService(VoidAuthAntiAbuseStore store, VoidAuthAntiAbuseConfig config,
            Clock clock, byte[] serverKey) {
        this(store, config, clock, serverKey, System.getLogger("VoidAuth.AntiAbuse"));
    }

    public VoidAuthAntiAbuseService(VoidAuthAntiAbuseStore store, VoidAuthAntiAbuseConfig config,
            Clock clock, byte[] serverKey, System.Logger logger) {
        this(store, config, clock, serverKey, logger, VoidAuthMessageResolver.englishOnly());
    }

    /** @param console resolves the translated console lines; fail-safe, never null */
    public VoidAuthAntiAbuseService(VoidAuthAntiAbuseStore store, VoidAuthAntiAbuseConfig config,
            Clock clock, byte[] serverKey, System.Logger logger, VoidAuthMessageResolver console) {
        if (store == null || config == null || clock == null || serverKey == null || serverKey.length != 32) {
            throw new IllegalArgumentException("Invalid anti-abuse configuration");
        }
        this.store = store;
        this.config = config;
        this.clock = clock;
        this.key = serverKey.clone();
        this.logger = Objects.requireNonNull(logger, "logger");
        this.console = Objects.requireNonNull(console, "console");
    }

    /** The active configuration snapshot. */
    public VoidAuthAntiAbuseConfig config() {
        return config;
    }

    /**
     * Reduces an address to its keyed tag.
     *
     * @param address the plain address of the connection
     * @return a 64 character hexadecimal tag that never reveals the address
     */
    public String tag(String address) {
        String value = normalize(address);
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            mac.update(TAG_PREFIX.getBytes(StandardCharsets.UTF_8));
            byte[] result = mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(result);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Anti-abuse tagging unavailable", ex);
        }
    }

    /**
     * Evaluates the anti-abuse rules for a connection.
     *
     * @param address plain address of the connection
     * @param existingAccount true when the player already owns an account
     * @param premiumOrOriginal true for premium/original accounts, which are exempt
     * @return the decision; {@link Action#ALLOW} when nothing was detected or when a check failed
     */
    public Decision evaluate(String address, boolean existingAccount, boolean premiumOrOriginal) {
        if (premiumOrOriginal) {
            return new Decision(Action.ALLOW, "premium-or-original", 0, 0);
        }
        if (!config.accountLimitEnabled() && !config.burstDetectionEnabled()) {
            return new Decision(Action.ALLOW, "disabled", 0, 0);
        }
        String tag = tag(address);
        try {
            int accounts = config.accountLimitEnabled() ? store.countAccounts(tag) : 0;
            int burst = config.burstDetectionEnabled()
                    ? store.countAccountsSince(tag, clock.millis() - config.burstWindowSeconds() * 1000L)
                    : 0;

            if (config.burstDetectionEnabled() && burst >= config.burstAccounts()) {
                String reason = "burst";
                logger.log(System.Logger.Level.WARNING, console.resolve("console.antabuse.burst",
                        java.util.Map.of("burst", String.valueOf(burst),
                                "window", String.valueOf(config.burstWindowSeconds()),
                                "tag", shortTag(tag)),
                        "%server_name%: possible automated account creation detected ({burst} new accounts from"
                                + " the same address in {window} seconds, tag {tag})."));
                return decision(config.burstPolicy(), reason, accounts, burst);
            }
            if (config.accountLimitEnabled() && !existingAccount && accounts >= config.accountsPerIp()) {
                return decision(config.accountPolicy(), "account-limit", accounts, burst);
            }
            return new Decision(Action.ALLOW, "ok", accounts, burst);
        } catch (SQLException ex) {
            logger.log(System.Logger.Level.WARNING, console.resolve("console.antabuse.check-failed",
                    java.util.Map.of("error", String.valueOf(ex.getMessage())),
                    "%server_name%: anti-abuse check failed, the connection is allowed: {error}"));
            return new Decision(Action.ALLOW, "unavailable", 0, 0);
        }
    }

    /**
     * Records a new account created from the given address.
     *
     * @param address plain address of the connection
     * @param accountUuid identifier of the account that was created
     * @return true when the account was counted, false when it was already known or failed
     */
    public boolean registerAccount(String address, UUID accountUuid) {
        Objects.requireNonNull(accountUuid, "accountUuid");
        if (!config.accountLimitEnabled() && !config.burstDetectionEnabled()) return false;
        try {
            return store.recordAccount(tag(address), accountUuid, clock.millis());
        } catch (SQLException ex) {
            logger.log(System.Logger.Level.WARNING, console.resolve("console.antabuse.record-failed",
                    java.util.Map.of("error", String.valueOf(ex.getMessage())),
                    "%server_name%: could not record the new account in the anti-abuse counters: {error}"));
            return false;
        }
    }

    /** Number of accounts already counted for the given address. */
    public int accountCount(String address) {
        try {
            return store.countAccounts(tag(address));
        } catch (SQLException ex) {
            logger.log(System.Logger.Level.WARNING, console.resolve("console.antabuse.read-failed",
                    java.util.Map.of("error", String.valueOf(ex.getMessage())),
                    "%server_name%: could not read the anti-abuse counters: {error}"));
            return 0;
        }
    }

    private Decision decision(VoidAuthAntiAbuseConfig.Policy policy, String reason, int accounts, int burst) {
        Action action = policy == VoidAuthAntiAbuseConfig.Policy.BLOQUEAR ? Action.BLOCK : Action.WARN;
        if (action == Action.WARN) {
            logger.log(System.Logger.Level.WARNING, console.resolve("console.antabuse.rule-warn",
                    java.util.Map.of("reason", reason, "accounts", String.valueOf(accounts),
                            "burst", String.valueOf(burst)),
                    "%server_name%: anti-abuse rule {reason} triggered (accounts: {accounts}, recent: {burst})."));
        }
        return new Decision(action, reason, accounts, burst);
    }

    private static String shortTag(String tag) {
        return tag == null ? "?" : tag.substring(0, Math.min(12, tag.length()));
    }

    private static String normalize(String address) {
        if (address == null || address.isBlank() || address.length() > 64 || address.indexOf(' ') >= 0) {
            throw new IllegalArgumentException("Invalid player address");
        }
        return address.toLowerCase(java.util.Locale.ROOT);
    }

    /** Length of the burst window in milliseconds. */
    public long burstWindowMillis() {
        return Duration.ofSeconds(config.burstWindowSeconds()).toMillis();
    }
}
