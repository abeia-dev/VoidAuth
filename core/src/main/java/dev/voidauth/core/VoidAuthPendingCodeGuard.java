package dev.voidauth.core;

import java.util.UUID;

/** Keeps public chat closed during 2FA enrollment so no setup material can be pasted into it. */
public final class VoidAuthPendingCodeGuard {
    private VoidAuthPendingCodeGuard() { }

    /** Applies to chat only; commands continue through the platform's normal command flow. */
    public static boolean shouldBlockChat(VoidAuthRecoveryService recovery, UUID playerId) {
        return recovery != null && playerId != null && recovery.hasPendingEnrollment(playerId);
    }
}
