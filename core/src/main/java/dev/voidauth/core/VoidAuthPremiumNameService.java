package dev.voidauth.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Synchronizes the stored name of a verified original (premium) account with the nickname
 * Mojang currently reports.
 *
 * <p>Premium accounts are keyed by their immutable Mojang UUID, so the inventory, stats,
 * permissions and every other record tied to the account follow the UUID automatically; only
 * the stored display name can go stale when the player renames the official nick at Mojang.
 * This service updates that stored name after the platform has cryptographically verified the
 * premium identity for the current nickname.</p>
 *
 * <p>The service never merges accounts: when the verified name already belongs to a different
 * account the rename is refused and both accounts stay untouched. Unverified, premium-pending
 * and offline (pirate) sessions are never renamed, because the platform only invokes this
 * service after a successful Mojang proof and because the rename refuses accounts without the
 * verified {@code JAVA_PREMIUM} identity link for the verified UUID.</p>
 */
public final class VoidAuthPremiumNameService {
    /** Nicknames are restricted to letters, digits and underscore, between 3 and 16 characters. */
    private static final Pattern VALID_NAME = Pattern.compile("[A-Za-z0-9_]{3,16}");

    public enum Outcome {
        /** The stored name was updated to the verified name. */
        RENAMED,
        /** The stored name already matches the verified name; nothing changed. */
        UNCHANGED,
        /** No account is linked to the verified premium identity. */
        UNKNOWN_ACCOUNT,
        /** The verified name already belongs to a different account; no row was modified. */
        NAME_TAKEN,
        /** The verified name is not a valid nickname. */
        INVALID_NAME,
        /** The automatic rename is disabled by configuration. */
        DISABLED,
        /** The rename could not be applied; the login continues with the old stored name. */
        FAILED
    }

    /** Result of a synchronization attempt, carrying the names involved for admin reporting. */
    public record Result(Outcome outcome, String previousName, String requestedName) { }

    private final VoidAuthAccountStore accounts;
    private final boolean enabled;

    /** Convenience constructor for callers that always keep the automatic rename enabled. */
    public VoidAuthPremiumNameService(VoidAuthAccountStore accounts) {
        this(accounts, true);
    }

    public VoidAuthPremiumNameService(VoidAuthAccountStore accounts, boolean enabled) {
        this.accounts = Objects.requireNonNull(accounts);
        this.enabled = enabled;
    }

    /**
     * Synchronizes the stored name of an already Mojang-verified premium account.
     *
     * <p>Call only after a cryptographic Mojang verification succeeded for this UUID. A failed
     * rename must never block the login, so every problem is reported as an outcome instead of
     * an exception, and the old stored name keeps working until a rename actually completes.</p>
     */
    public Result sync(UUID verifiedUuid, String verifiedName) {
        if (!enabled) return new Result(Outcome.DISABLED, null, verifiedName);
        if (verifiedUuid == null || verifiedName == null
                || !VALID_NAME.matcher(verifiedName).matches())
            return new Result(Outcome.INVALID_NAME, null, verifiedName);
        try {
            UUID accountUuid = accounts.resolveIdentity(
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, verifiedUuid).orElse(null);
            if (accountUuid == null) return new Result(Outcome.UNKNOWN_ACCOUNT, null, verifiedName);
            var account = accounts.find(accountUuid);
            if (account.isEmpty()) return new Result(Outcome.UNKNOWN_ACCOUNT, null, verifiedName);
            String previous = account.get().name();
            if (previous.equals(verifiedName)) return new Result(Outcome.UNCHANGED, previous, verifiedName);
            return switch (accounts.rename(accountUuid, verifiedName)) {
                case RENAMED -> new Result(Outcome.RENAMED, previous, verifiedName);
                case UNCHANGED -> new Result(Outcome.UNCHANGED, previous, verifiedName);
                case NOT_FOUND -> new Result(Outcome.UNKNOWN_ACCOUNT, previous, verifiedName);
                case NAME_TAKEN -> new Result(Outcome.NAME_TAKEN, previous, verifiedName);
            };
        } catch (SQLException ex) {
            return new Result(Outcome.FAILED, null, verifiedName);
        }
    }

    /**
     * Reads {@code authentication.rename-original-nick} from config.yml. Missing, invalid or
     * unreadable values keep the rename enabled, matching the shipped default, so a broken
     * configuration can never lock owners out of their renamed accounts.
     */
    public static boolean renameEnabled(Path configFile) {
        try {
            JsonNode root = new ObjectMapper(new YAMLFactory()).readTree(configFile.toFile());
            JsonNode value = root == null ? null : root.path("authentication").path("rename-original-nick");
            return value == null || !value.isBoolean() || value.booleanValue();
        } catch (IOException | RuntimeException ex) {
            return true;
        }
    }
}
