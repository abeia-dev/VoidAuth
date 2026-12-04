/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.util.Collection;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Name admission helpers shared by the platform login hooks.
 *
 * <p>Provides the three checks a login pipeline needs before a connection is accepted:
 * the nickname syntax, an online duplicate detection that ignores letter case and a
 * case mismatch resolution that returns the real registered name.
 */
public final class VoidAuthNameAdmission {
    /** Nicknames are restricted to letters, digits and underscore, between 3 and 16 characters. */
    private static final Pattern VALID_NICKNAME = Pattern.compile("[A-Za-z0-9_]{3,16}");

    private VoidAuthNameAdmission() {
    }

    /**
     * Checks whether the nickname matches {@code [A-Za-z0-9_]{3,16}}.
     *
     * @param name nickname to validate, may be {@code null}
     * @return {@code true} when the nickname is syntactically valid
     */
    public static boolean isValidNickname(String name) {
        return name != null && VALID_NICKNAME.matcher(name).matches();
    }

    /**
     * Normalises a nickname for case-insensitive comparisons.
     *
     * @param name nickname to normalise, may be {@code null}
     * @return the lowercase form of the nickname or {@code null} when the nickname is {@code null}
     */
    public static String caseKey(String name) {
        return name == null ? null : name.toLowerCase(Locale.ROOT);
    }

    /**
     * Looks for an already connected player whose nickname only differs by letter case.
     *
     * @param name nickname of the connecting player, may be {@code null}
     * @param onlineNames nicknames of the players currently connected, may be {@code null}
     * @return the connected nickname that collides with {@code name}, if any
     */
    public static Optional<String> findOnlineDuplicate(String name, Collection<String> onlineNames) {
        if (name == null || onlineNames == null) return Optional.empty();
        for (String online : onlineNames) {
            if (online != null && online.equalsIgnoreCase(name)) return Optional.of(online);
        }
        return Optional.empty();
    }

    /**
     * Detects a duplicated online connection by nickname, ignoring letter case.
     *
     * @param name nickname of the connecting player, may be {@code null}
     * @param onlineNames nicknames of the players currently connected, may be {@code null}
     * @return {@code true} when another connection already uses the nickname
     */
    public static boolean isDuplicateOnline(String name, Collection<String> onlineNames) {
        return findOnlineDuplicate(name, onlineNames).isPresent();
    }

    /**
     * Resolves the registered nickname when the informed nickname differs only by letter case.
     *
     * <p>An exact match is not a mismatch, and a nickname that differs by more than letter
     * case is ignored.
     *
     * @param name nickname informed by the connecting player, may be {@code null}
     * @param registeredNames registered nicknames to compare against, may be {@code null}
     * @return the real registered nickname when the informed one is a case mismatch
     */
    public static Optional<String> resolveCaseMismatch(String name, Collection<String> registeredNames) {
        if (name == null || registeredNames == null) return Optional.empty();
        for (String registered : registeredNames) {
            if (registered == null || registered.equals(name)) continue;
            if (registered.equalsIgnoreCase(name)) return Optional.of(registered);
        }
        return Optional.empty();
    }

    /**
     * Resolves the registered nickname through a case-insensitive lookup.
     *
     * <p>The lookup receives the {@link #caseKey(String) case key} of the informed nickname and
     * returns the real registered nickname, when one exists.
     *
     * @param name nickname informed by the connecting player, may be {@code null}
     * @param registeredLookup lookup of the real registered nickname, may be {@code null}
     * @return the real registered nickname when the informed one is a case mismatch
     */
    public static Optional<String> resolveCaseMismatch(String name,
            Function<String, Optional<String>> registeredLookup) {
        if (name == null || registeredLookup == null) return Optional.empty();
        Optional<String> registered = registeredLookup.apply(caseKey(name));
        if (registered == null || registered.isEmpty()) return Optional.empty();
        String real = registered.get();
        if (real == null || real.equals(name)) return Optional.empty();
        return real.equalsIgnoreCase(name) ? Optional.of(real) : Optional.empty();
    }
}
