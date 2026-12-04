/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.api;

import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Platform-independent pre-login event, fired before any authentication is attempted.
 * Cancelling it prevents the login from proceeding; the optional cancel reason can be
 * shown to the player or logged by the platform adapter.
 *
 * <p>Identity is limited to the immutable {@link UUID} and name. This event deliberately
 * exposes no password, hash, or other credential material.
 */
public final class VoidAuthPreLoginEvent {
    private final UUID uuid;
    private final String name;
    private volatile boolean cancelled;
    private volatile String cancelReason;

    public VoidAuthPreLoginEvent(UUID uuid, String name) {
        this.uuid = Objects.requireNonNull(uuid, "uuid");
        this.name = Objects.requireNonNull(name, "name");
        if (this.name.isBlank()) throw new IllegalArgumentException("name must not be blank");
    }

    /** Immutable account UUID of the login attempt. */
    public UUID getUuid() { return uuid; }

    /** Immutable player name of the login attempt. */
    public String getName() { return name; }

    public boolean isCancelled() { return cancelled; }

    /** Cancels or un-cancels the event; un-cancelling also clears the cancel reason. */
    public void setCancelled(boolean cancelled) {
        this.cancelled = cancelled;
        if (!cancelled) this.cancelReason = null;
    }

    /** Cancels the login without a reason. */
    public void cancel() { setCancelled(true); }

    /** Cancels the login with an optional reason; {@code null} means no reason. */
    public void cancel(String reason) {
        this.cancelReason = reason;
        this.cancelled = true;
    }

    /** Optional reason set by the listener that cancelled the event. */
    public Optional<String> getCancelReason() { return Optional.ofNullable(cancelReason); }

    @Override public String toString() {
        return "VoidAuthPreLoginEvent[uuid=" + uuid + ", name=" + name + ", cancelled=" + cancelled + "]";
    }
}
