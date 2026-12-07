package dev.voidauth.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Locale;
import java.util.Objects;

/**
 * Reads the {@code elyby:} section of config.yml.
 *
 * <p>Ely.by exposes a Mojang-compatible API rooted at {@code https://authserver.ely.by}:
 * profile lookups live at {@code /api/users/profiles/minecraft/{username}} and the session
 * proof at {@code /session/hasJoined?username=...&serverId=...} (no {@code /session/minecraft}
 * namespace, see {@code feature.no_mojang_namespace} in Ely.by's authlib-injector metadata).
 * Both endpoints are derived from the single {@code url-base} value.</p>
 *
 * <p>Fail-safe: a missing, unreadable or invalid section disables Ely.by completely, which
 * makes the provider-aware verifier behave exactly like the Mojang-only verifier.</p>
 */
public record VoidAuthElyByConfig(boolean enabled, URI baseUri, Duration connectTimeout,
        Duration requestTimeout) {
    public static final String DEFAULT_BASE_URL = "https://authserver.ely.by";
    public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(3);
    public static final Duration DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(5);
    private static final long MIN_TIMEOUT_SECONDS = 1;
    private static final long MAX_TIMEOUT_SECONDS = 30;

    public VoidAuthElyByConfig {
        Objects.requireNonNull(baseUri, "baseUri");
        Objects.requireNonNull(connectTimeout, "connectTimeout");
        Objects.requireNonNull(requestTimeout, "requestTimeout");
    }

    /** Mojang-compatible profile lookup base, always ending in {@code /}. */
    public URI profileBase() {
        return baseUri.resolve("/api/users/profiles/minecraft/");
    }

    /** Mojang-compatible session proof endpoint (no {@code /minecraft} namespace on Ely.by). */
    public URI sessionEndpoint() {
        return baseUri.resolve("/session/hasJoined");
    }

    public static VoidAuthElyByConfig disabled() {
        return new VoidAuthElyByConfig(false, URI.create(DEFAULT_BASE_URL),
                DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT);
    }

    /**
     * Loads {@code elyby.habilitado}, {@code elyby.url-base}, {@code elyby.tempo-conexao-segundos}
     * and {@code elyby.tempo-resposta-segundos}. Anything missing keeps the default; an insecure
     * or unparsable {@code url-base} disables the provider instead of calling an untrusted host.
     */
    public static VoidAuthElyByConfig load(Path configFile) {
        try {
            JsonNode root = new ObjectMapper(new YAMLFactory()).readTree(configFile.toFile());
            JsonNode ely = root == null ? null : root.path("elyby");
            if (ely == null || !ely.path("habilitado").isBoolean()
                    || !ely.path("habilitado").booleanValue()) return disabled();
            URI base;
            try {
                base = URI.create(ely.path("url-base").asText(DEFAULT_BASE_URL).trim());
            } catch (RuntimeException ex) {
                return disabled();
            }
            if (!isSecureBase(base)) return disabled();
            Duration connect = Duration.ofSeconds(clamp(ely.path("tempo-conexao-segundos")
                    .asLong(DEFAULT_CONNECT_TIMEOUT.toSeconds()), MIN_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS));
            Duration request = Duration.ofSeconds(clamp(ely.path("tempo-resposta-segundos")
                    .asLong(DEFAULT_REQUEST_TIMEOUT.toSeconds()), MIN_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS));
            return new VoidAuthElyByConfig(true, base, connect, request);
        } catch (IOException | RuntimeException ex) {
            return disabled();
        }
    }

    /** HTTPS for any host; plain HTTP only for loopback addresses (local test stubs). */
    static boolean isSecureBase(URI base) {
        if (base == null || base.getHost() == null) return false;
        String scheme = base.getScheme() == null ? "" : base.getScheme().toLowerCase(Locale.ROOT);
        if ("https".equals(scheme)) return true;
        if (!"http".equals(scheme)) return false;
        String host = base.getHost().toLowerCase(Locale.ROOT);
        return "localhost".equals(host) || "127.0.0.1".equals(host) || "[::1]".equals(host)
                || "::1".equals(host);
    }

    private static long clamp(long value, long min, long max) {
        return Math.max(min, Math.min(max, value));
    }
}
