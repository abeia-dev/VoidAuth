package dev.voidauth.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

/**
 * Impersonation settings from the optional top-level {@code impersonacao} section of
 * {@code config.yml}. A missing file, section or key keeps the defaults; a present but
 * invalid value fails like the other configuration loaders, so a broken file is never
 * silently ignored.
 */
public record VoidAuthImpersonationSettings(int ticketTtlSeconds) {
    public static final int DEFAULT_TICKET_TTL_SECONDS = 60;
    public static final int MIN_TICKET_TTL_SECONDS = 10;
    public static final int MAX_TICKET_TTL_SECONDS = 3600;

    /** Shared mapper; Jackson mappers are thread safe once configured. */
    private static final ObjectMapper MAPPER = new ObjectMapper(new YAMLFactory());

    public VoidAuthImpersonationSettings {
        if (ticketTtlSeconds < MIN_TICKET_TTL_SECONDS || ticketTtlSeconds > MAX_TICKET_TTL_SECONDS) {
            throw new IllegalArgumentException("impersonation ticket TTL must be between "
                    + MIN_TICKET_TTL_SECONDS + " and " + MAX_TICKET_TTL_SECONDS + " seconds");
        }
    }

    /** Built-in defaults, matching the documented {@code config.yml} block. */
    public static VoidAuthImpersonationSettings defaults() {
        return new VoidAuthImpersonationSettings(DEFAULT_TICKET_TTL_SECONDS);
    }

    /** TTL applied to newly issued impersonation tickets. */
    public Duration ticketTtl() {
        return Duration.ofSeconds(ticketTtlSeconds);
    }

    /**
     * Loads the {@code impersonacao} section of the given configuration file.
     *
     * @throws IOException when the section exists but holds an invalid value
     */
    public static VoidAuthImpersonationSettings load(Path configFile) throws IOException {
        if (configFile == null || !Files.isRegularFile(configFile)) return defaults();
        JsonNode root = MAPPER.readTree(configFile.toFile());
        if (root == null || root.isMissingNode() || !root.isObject()) return defaults();
        JsonNode section = root.path("impersonacao");
        if (section.isMissingNode() || section.isNull()) return defaults();
        if (!section.isObject()) throw new IOException("impersonacao must be a mapping");
        JsonNode ttl = section.path("validade-segundos");
        if (ttl.isMissingNode() || ttl.isNull()) return defaults();
        if (!ttl.isIntegralNumber() || !ttl.canConvertToInt())
            throw new IOException("impersonacao.validade-segundos must be an integer");
        try {
            return new VoidAuthImpersonationSettings(ttl.intValue());
        } catch (IllegalArgumentException ex) {
            throw new IOException("Invalid impersonacao configuration: " + ex.getMessage(), ex);
        }
    }
}
