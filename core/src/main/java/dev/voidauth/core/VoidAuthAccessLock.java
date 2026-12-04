/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Server access lock shared by every platform adapter.
 *
 * <p>The lock answers two questions for the login and registration hooks:</p>
 * <ul>
 *   <li>{@link #registrationAllowed(boolean)} — may a registration run right now?</li>
 *   <li>{@link #loginAllowed(boolean, boolean)} — may a login run right now?</li>
 * </ul>
 *
 * <p>The three modes are:</p>
 * <ul>
 *   <li>{@link Mode#OPEN} — registration and login are unrestricted.</li>
 *   <li>{@link Mode#REGISTRATION_LOCKED} — new accounts (offline and original) cannot be
 *       created, while accounts that already exist may still log in. Registering a password on
 *       an account that already has a row stays allowed because no new account is created.</li>
 *   <li>{@link Mode#FULLY_LOCKED} — registration and login are refused for everybody; only a
 *       player holding {@link #BYPASS_PERMISSION} enters.</li>
 * </ul>
 *
 * <p>The active mode is held in an {@link AtomicReference}, so toggling the lock from the
 * console and querying it from the login hooks are safe from any thread and a mode change is
 * observed immediately by the next query.</p>
 */
public final class VoidAuthAccessLock {

    /** Permission node that lets an administrator enter while the server is locked. */
    public static final String BYPASS_PERMISSION = "voidauth.lock.bypass";

    /** Message shown while new accounts are refused and existing accounts may still log in. */
    public static final String REGISTRATION_LOCKED_MESSAGE =
            "VoidAuth: registration is locked on this server. Only accounts that already exist can log in.";

    /** Message shown while the server refuses every registration and login. */
    public static final String FULLY_LOCKED_MESSAGE =
            "VoidAuth: the server is fully locked. Registration and login are disabled for everyone.";

    /** Message shown when the only reason a player is blocked is the missing bypass permission. */
    public static final String BYPASS_REQUIRED_MESSAGE =
            "VoidAuth: the server is fully locked. You need the '" + BYPASS_PERMISSION
                    + "' permission to enter.";

    /** Lock modes accepted by the console command. */
    public enum Mode {
        /** Everything is allowed. */
        OPEN,
        /** New accounts are refused; existing accounts may log in. */
        REGISTRATION_LOCKED,
        /** Every registration and login is refused; only the administrative bypass enters. */
        FULLY_LOCKED;

        /**
         * The next mode of the console toggle cycle.
         *
         * @return {@link #REGISTRATION_LOCKED} after {@link #OPEN}, {@link #FULLY_LOCKED} after
         *         {@link #REGISTRATION_LOCKED} and {@link #OPEN} after {@link #FULLY_LOCKED}
         */
        public Mode next() {
            return switch (this) {
                case OPEN -> REGISTRATION_LOCKED;
                case REGISTRATION_LOCKED -> FULLY_LOCKED;
                case FULLY_LOCKED -> OPEN;
            };
        }

        /**
         * Parses a console argument into a mode, ignoring case, spaces and dashes.
         *
         * @param input the raw argument, may be {@code null}
         * @return the matching mode
         * @throws IllegalArgumentException when the argument is missing or unknown
         */
        public static Mode parse(String input) {
            if (input == null) throw new IllegalArgumentException("Access lock mode must not be null");
            String normalized = input.trim().toUpperCase(Locale.ROOT).replace('-', '_').replace(' ', '_');
            return switch (normalized) {
                case "OPEN", "UNLOCKED", "NONE" -> OPEN;
                case "REGISTRATION_LOCKED", "REGISTRATION", "REG_LOCKED" -> REGISTRATION_LOCKED;
                case "FULLY_LOCKED", "FULL_LOCKED", "FULL", "LOCKED" -> FULLY_LOCKED;
                default -> throw new IllegalArgumentException("Unknown access lock mode: " + input);
            };
        }
    }

    private final AtomicReference<Mode> mode = new AtomicReference<>(Mode.OPEN);

    /** The mode currently enforced. */
    public Mode mode() {
        return mode.get();
    }

    /**
     * Replaces the enforced mode. The new mode applies to the next query.
     *
     * @param newMode the mode to enforce, must not be {@code null}
     */
    public void setMode(Mode newMode) {
        mode.set(Objects.requireNonNull(newMode, "newMode"));
    }

    /**
     * Advances the lock to the next mode of the console toggle cycle.
     *
     * @return the mode enforced after the change
     */
    public Mode toggleMode() {
        return mode.updateAndGet(current -> current.next());
    }

    /** True while any registration or login is restricted. */
    public boolean isLocked() {
        return mode.get() != Mode.OPEN;
    }

    /**
     * Decides whether a registration may run under the current mode.
     *
     * <p>Without the administrative bypass the answer is:</p>
     * <ul>
     *   <li>{@link Mode#OPEN} — always allowed.</li>
     *   <li>{@link Mode#REGISTRATION_LOCKED} — allowed only when the account already exists,
     *       because a missing account means a brand-new offline or original account.</li>
     *   <li>{@link Mode#FULLY_LOCKED} — never allowed.</li>
     * </ul>
     *
     * @param accountExists true when the account already has a row in the account store
     * @return true when the registration may proceed
     */
    public boolean registrationAllowed(boolean accountExists) {
        return registrationAllowed(accountExists, false);
    }

    /**
     * Decides whether a registration may run, taking the administrative bypass into account.
     *
     * <p>A player holding {@link #BYPASS_PERMISSION} is never refused by the lock, so an
     * administrator can still create the account needed to enter a locked server.</p>
     *
     * @param accountExists true when the account already has a row in the account store
     * @param hasBypassPermission true when the player holds {@link #BYPASS_PERMISSION}
     * @return true when the registration may proceed
     */
    public boolean registrationAllowed(boolean accountExists, boolean hasBypassPermission) {
        if (hasBypassPermission) return true;
        return switch (mode.get()) {
            case OPEN -> true;
            case REGISTRATION_LOCKED -> accountExists;
            case FULLY_LOCKED -> false;
        };
    }

    /**
     * Decides whether a login may run under the current mode.
     *
     * <p>Without the administrative bypass the answer is:</p>
     * <ul>
     *   <li>{@link Mode#OPEN} — always allowed.</li>
     *   <li>{@link Mode#REGISTRATION_LOCKED} — allowed only for accounts that already exist.</li>
     *   <li>{@link Mode#FULLY_LOCKED} — never allowed.</li>
     * </ul>
     *
     * @param accountExists true when the account already has a row in the account store
     * @param hasBypassPermission true when the player holds {@link #BYPASS_PERMISSION}
     * @return true when the login may proceed
     */
    public boolean loginAllowed(boolean accountExists, boolean hasBypassPermission) {
        if (hasBypassPermission) return true;
        return switch (mode.get()) {
            case OPEN -> true;
            case REGISTRATION_LOCKED -> accountExists;
            case FULLY_LOCKED -> false;
        };
    }

    /**
     * The reason the current mode refuses an operation.
     *
     * @return the mode specific message, or an empty string while the mode is
     *         {@link Mode#OPEN}
     */
    public String blockedMessage() {
        return switch (mode.get()) {
            case OPEN -> "";
            case REGISTRATION_LOCKED -> REGISTRATION_LOCKED_MESSAGE;
            case FULLY_LOCKED -> FULLY_LOCKED_MESSAGE;
        };
    }

    /**
     * The message shown when a player is blocked because the bypass permission is missing.
     *
     * @return a message naming {@link #BYPASS_PERMISSION}
     */
    public String bypassRequiredMessage() {
        return BYPASS_REQUIRED_MESSAGE;
    }

    /**
     * The message a blocked player should receive.
     *
     * <p>Players holding {@link #BYPASS_PERMISSION} are never blocked and receive an empty
     * string. A player blocked by {@link Mode#FULLY_LOCKED} is told which permission is
     * missing; a player blocked by {@link Mode#REGISTRATION_LOCKED} receives the registration
     * message.</p>
     *
     * @param hasBypassPermission true when the player holds {@link #BYPASS_PERMISSION}
     * @return the message to show, empty when the player is allowed in
     */
    public String accessMessage(boolean hasBypassPermission) {
        if (hasBypassPermission) return "";
        return switch (mode.get()) {
            case OPEN -> "";
            case REGISTRATION_LOCKED -> REGISTRATION_LOCKED_MESSAGE;
            case FULLY_LOCKED -> BYPASS_REQUIRED_MESSAGE;
        };
    }

    /**
     * Parses a console argument into a mode.
     *
     * @param input the raw argument, may be {@code null}
     * @return the matching mode
     * @throws IllegalArgumentException when the argument is missing or unknown
     */
    public static Mode parseMode(String input) {
        return Mode.parse(input);
    }
}
