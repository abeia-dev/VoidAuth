package dev.voidauth.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

/**
 * The {@code proxy} section of the Velocity {@code config.yml}: the login backend name and the
 * experimental proxy bridge switch with its shared secret.
 *
 * <p>Everything is fail-safe: a missing or unreadable file keeps the bridge disabled and the
 * well-known {@code login} backend, so a broken configuration can never stop the proxy from
 * starting. The secret may be given inline ({@code proxy.ponte.segredo}, Base64) or through a
 * file ({@code proxy.ponte.segredo-arquivo}; relative paths resolve inside the plugin data
 * folder and the file content wins over the inline value).</p>
 */
public final class VoidAuthProxyBridgeSettings {

    /** Name of the backend that locks unauthenticated players. */
    private final String loginServer;
    /** Shared secret with the backend; empty when not configured. */
    private final String secret;
    /** Whether the bridge is switched on in the configuration. */
    private final boolean enabled;

    private VoidAuthProxyBridgeSettings(String loginServer, String secret, boolean enabled) {
        this.loginServer = loginServer;
        this.secret = secret;
        this.enabled = enabled;
    }

    /** The safe defaults: bridge off, empty secret, {@code login} backend. */
    public static VoidAuthProxyBridgeSettings disabled() {
        return new VoidAuthProxyBridgeSettings("login", "", false);
    }

    /**
     * Reads {@code configFile}; never throws.
     *
     * @param configFile the plugin {@code config.yml}
     * @param dataDirectory folder used to resolve a relative {@code segredo-arquivo}
     * @param logger target for the warning when the file cannot be read; may be null
     */
    public static VoidAuthProxyBridgeSettings load(Path configFile, Path dataDirectory,
            System.Logger logger) {
        Objects.requireNonNull(configFile, "configFile");
        try {
            JsonNode root = new ObjectMapper(new YAMLFactory()).readTree(configFile.toFile());
            JsonNode proxy = root == null ? null : root.path("proxy");
            if (proxy == null || !proxy.isObject()) return disabled();
            JsonNode bridge = proxy.path("ponte");
            String secret = bridge.path("segredo").asText("");
            String secretFile = bridge.path("segredo-arquivo").asText("");
            if (secretFile != null && !secretFile.isBlank()) {
                secret = readSecretFile(dataDirectory.resolve(secretFile.trim()), logger);
            }
            String loginServer = proxy.path("login-server").asText("login");
            if (loginServer == null || loginServer.isBlank()) loginServer = "login";
            boolean enabled = bridge.path("habilitado").asBoolean(false);
            return new VoidAuthProxyBridgeSettings(loginServer, secret == null ? "" : secret.trim(), enabled);
        } catch (IOException | RuntimeException ex) {
            if (logger != null) logger.log(System.Logger.Level.WARNING,
                    "Could not read the VoidAuth proxy bridge settings; the bridge stays disabled.", ex);
            return disabled();
        }
    }

    private static String readSecretFile(Path file, System.Logger logger) {
        try {
            if (!Files.isRegularFile(file)) return "";
            String content = Files.readString(file).trim();
            if (content.isEmpty() && logger != null) logger.log(System.Logger.Level.WARNING,
                    "The VoidAuth proxy bridge secret file is empty: " + file);
            return content;
        } catch (IOException ex) {
            if (logger != null) logger.log(System.Logger.Level.WARNING,
                    "Could not read the VoidAuth proxy bridge secret file: " + file, ex);
            return "";
        }
    }

    /** Backend that locks unauthenticated players; never null or blank. */
    public String loginServer() {
        return loginServer == null || loginServer.isBlank() ? "login" : loginServer;
    }

    /** Shared secret; empty when not configured. */
    public String secret() {
        return secret;
    }

    /** Whether the configuration switches the bridge on. */
    public boolean enabled() {
        return enabled;
    }

    /** True when the secret is present; the backend name is always normalized. */
    public boolean isComplete() {
        return secret != null && !secret.isBlank();
    }

    @Override public String toString() {
        // Never include the secret (not even its length): this class is logged on misconfiguration.
        return "VoidAuthProxyBridgeSettings[loginServer=" + loginServer()
                + ", enabled=" + enabled + ", secret=" + (isComplete() ? "(configured)" : "(empty)") + "]";
    }
}
