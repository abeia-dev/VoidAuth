package dev.voidauth.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Locale;

/**
 * Effective login/register UI mode read from {@code authentication.auth-method}.
 *
 * <p>{@code form} (the default) shows the Paper pre-join dialog; {@code chat} authenticates
 * through the in-game chat commands ({@code /login}, {@code /register}). Clients older than
 * 1.21.6 cannot render the dialog, so the platform adapters fall back to chat for those
 * connections only, regardless of this setting.</p>
 */
public enum VoidAuthUiMode {
    FORM, CHAT;

    public static VoidAuthUiMode load(Path config) throws IOException {
        var root = new ObjectMapper(new YAMLFactory()).readTree(config.toFile());
        if (root == null || !root.isObject()) throw new IOException("Invalid authentication configuration");
        var authentication = root.path("authentication");
        if (!authentication.isMissingNode() && !authentication.isObject())
            throw new IOException("Invalid authentication configuration");
        var value = authentication.path("auth-method");
        if (!value.isMissingNode() && !value.isTextual()) throw new IOException("Invalid authentication method");
        String selected = value.asText("form").trim().toLowerCase(Locale.ROOT);
        return switch (selected) {
            case "form", "dialog" -> FORM;
            case "chat" -> CHAT;
            default -> throw new IOException("Unsupported authentication method: " + selected);
        };
    }
}
