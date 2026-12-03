/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.util.List;
import java.nio.file.Path;
import java.io.IOException;
import java.util.Optional;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

public record VoidAuthPasswordPolicy(int minimumLength, int maximumLength, List<String> blocked) {
    /** The rule a candidate password breaks. */
    public enum Rejection {
        /** No password was supplied. */
        NULL_PASSWORD,
        /** The password is shorter than {@link VoidAuthPasswordPolicy#minimumLength()}. */
        TOO_SHORT,
        /** The password is longer than {@link VoidAuthPasswordPolicy#maximumLength()}. */
        TOO_LONG,
        /** The password contains at least one whitespace character. */
        CONTAINS_WHITESPACE,
        /** The password is on the blocked list, compared without regard to case. */
        BLOCKED
    }

    public VoidAuthPasswordPolicy {
        if (minimumLength < 1 || maximumLength < minimumLength || maximumLength > 1024)
            throw new IllegalArgumentException("Invalid password length limits");
        blocked = List.copyOf(blocked);
    }

    public static VoidAuthPasswordPolicy defaults() {
        return new VoidAuthPasswordPolicy(8, 128, List.of("password", "12345678", "qwerty123"));
    }

    public static VoidAuthPasswordPolicy load(Path config) throws IOException {
        var root = new ObjectMapper(new YAMLFactory()).readTree(config.toFile());
        if (root == null || !root.isObject()) throw new IOException("Configuration must be a mapping");
        var node = root.path("passwords");
        if (!node.isMissingNode() && !node.isObject()) throw new IOException("Password settings must be a mapping");
        for (String key : List.of("minimum-length", "maximum-length")) {
            if (node.has(key) && (!node.path(key).isIntegralNumber() || !node.path(key).canConvertToInt()))
                throw new IOException("Password length settings must be integers");
        }
        var denied = new java.util.ArrayList<String>();
        if (node.has("blocked")) {
            if (!node.path("blocked").isArray()) throw new IOException("Password blocked list must be an array");
            for (var value : node.path("blocked")) {
                if (!value.isTextual()) throw new IOException("Blocked password entries must be text");
                denied.add(value.textValue());
            }
        } else denied.addAll(defaults().blocked());
        return new VoidAuthPasswordPolicy(node.path("minimum-length").asInt(8),
                node.path("maximum-length").asInt(128), denied);
    }

    /**
     * Checks whether a password satisfies every rule of this policy.
     *
     * @param password the candidate password
     * @return true when the password is accepted
     */
    public boolean accepts(char[] password) {
        return rejectionReason(password).isEmpty();
    }

    /**
     * Explains why a password is refused.
     *
     * <p>Besides the configured length limits and the blocked list, a password is refused when it
     * contains any whitespace character. This covers the plain space, tabs, line breaks and every
     * Unicode space reported by {@link Character#isWhitespace(char)}, wherever it appears in the
     * password.</p>
     *
     * @param password the candidate password
     * @return the broken rule, or an empty optional when the password is accepted
     */
    public Optional<Rejection> rejectionReason(char[] password) {
        if (password == null) return Optional.of(Rejection.NULL_PASSWORD);
        if (password.length < minimumLength) return Optional.of(Rejection.TOO_SHORT);
        if (password.length > maximumLength) return Optional.of(Rejection.TOO_LONG);
        for (String value : blocked) {
            if (value.length() != password.length) continue;
            boolean equal = true;
            for (int i = 0; i < password.length; i++)
                equal &= Character.toLowerCase(password[i]) == Character.toLowerCase(value.charAt(i));
            if (equal) return Optional.of(Rejection.BLOCKED);
        }
        for (char character : password) {
            if (Character.isWhitespace(character)) return Optional.of(Rejection.CONTAINS_WHITESPACE);
        }
        return Optional.empty();
    }
}
