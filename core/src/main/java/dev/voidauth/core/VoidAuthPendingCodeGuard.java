package dev.voidauth.core;

import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Detects chat text that could leak the TOTP code of a pending 2FA enrollment.
 *
 * <p>While a player runs {@code /2fa setup} and waits for {@code /2fa confirm <code>}, the server
 * never sees the code before confirmation, so it cannot compare the message against the real value.
 * The guard therefore blocks any message that contains a run of at least six digits — the TOTP
 * length — optionally split by single spaces, because authenticator apps render the code grouped
 * ({@code 482 913}). Dashes and other punctuation are <em>not</em> treated as separators, so dates
 * like {@code 2020-12-07} keep chatting normally. Only the player with a pending enrollment is
 * restricted; the restriction follows {@link VoidAuthRecoveryService#hasPendingEnrollment}, so it
 * disappears by itself when the enrollment is confirmed, cancelled or expires.</p>
 */
public final class VoidAuthPendingCodeGuard {
    /** Six or more digits, each optionally followed by one space ("482 913"). */
    private static final Pattern CODE_LIKE = Pattern.compile("(?:[0-9] ?){6,}");

    private VoidAuthPendingCodeGuard() { }

    /**
     * Reports whether the message contains a run of at least six digits, optionally split by
     * single spaces (for example {@code 482913}, {@code 482 913} or {@code meu código é 482913}).
     *
     * @param message the raw chat message; {@code null} and blank messages never match
     */
    public static boolean containsTotpLikeCode(String message) {
        if (message == null || message.isEmpty()) return false;
        return CODE_LIKE.matcher(message).find();
    }

    /**
     * Reports whether a chat message from this player must be blocked because it could leak the
     * code of their pending enrollment.
     *
     * @param recovery the recovery service holding the pending state; {@code null} never blocks
     * @param playerId the chatting player
     * @param message  the raw chat message
     */
    public static boolean shouldBlockChat(VoidAuthRecoveryService recovery, UUID playerId, String message) {
        if (recovery == null || playerId == null) return false;
        return recovery.hasPendingEnrollment(playerId) && containsTotpLikeCode(message);
    }
}
