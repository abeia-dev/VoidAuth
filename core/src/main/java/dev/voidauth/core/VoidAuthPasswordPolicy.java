package dev.voidauth.core;

import java.util.List;
import java.nio.file.Path;
import java.io.IOException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

public record VoidAuthPasswordPolicy(int minimumLength, int maximumLength, List<String> blocked) {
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

    public boolean accepts(char[] password) {
        if (password == null || password.length < minimumLength || password.length > maximumLength) return false;
        for (String value : blocked) {
            if (value.length() != password.length) continue;
            boolean equal = true;
            for (int i = 0; i < password.length; i++)
                equal &= Character.toLowerCase(password[i]) == Character.toLowerCase(value.charAt(i));
            if (equal) return false;
        }
        return true;
    }
}
