package dev.voidauth.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Locale;

public enum VoidAuthIdentityMode {
    ONLINE, OFFLINE_ONLY, MIXED, ONLINE_ONLY, PROXY;

    public static VoidAuthIdentityMode load(Path config) throws IOException {
        var root = new ObjectMapper(new YAMLFactory()).readTree(config.toFile());
        if (root == null || !root.isObject()) throw new IOException("Invalid authentication configuration");
        var authentication = root.path("authentication");
        if (!authentication.isMissingNode() && !authentication.isObject())
            throw new IOException("Invalid authentication configuration");
        var value = authentication.path("identity-mode");
        if (!value.isMissingNode() && !value.isTextual()) throw new IOException("Invalid identity mode");
        try {
            String selected = value.asText("AUTO").trim().toUpperCase(Locale.ROOT).replace('-', '_');
            return switch (selected) {
                case "AUTO" -> MIXED;
                case "NETWORK" -> PROXY;
                case "ONLINEONLY" -> ONLINE_ONLY;
                default -> valueOf(selected);
            };
        } catch (IllegalArgumentException ex) {
            throw new IOException("Unsupported identity mode", ex);
        }
    }
}
