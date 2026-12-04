/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Locale;

public enum VoidAuthIdentityMode {
    ONLINE, OFFLINE_ONLY, MIXED, PROXY;

    public static VoidAuthIdentityMode load(Path config) throws IOException {
        var root = new ObjectMapper(new YAMLFactory()).readTree(config.toFile());
        if (root == null || !root.isObject()) throw new IOException("Invalid authentication configuration");
        var authentication = root.path("authentication");
        if (!authentication.isMissingNode() && !authentication.isObject())
            throw new IOException("Invalid authentication configuration");
        var value = authentication.path("identity-mode");
        if (!value.isMissingNode() && !value.isTextual()) throw new IOException("Invalid identity mode");
        try {
            String selected = value.asText("AUTO").toUpperCase(Locale.ROOT);
            return selected.equals("AUTO") ? MIXED : valueOf(selected);
        } catch (IllegalArgumentException ex) {
            throw new IOException("Unsupported identity mode", ex);
        }
    }
}
