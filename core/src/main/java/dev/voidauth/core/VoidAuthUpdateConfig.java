package dev.voidauth.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The {@code atualizacao} section of {@code config.yml}.
 *
 * <pre>
 * atualizacao:
 *   habilitado: true        # false disables every update check
 *   modo: AVISAR            # AVISAR = console notice only; BAIXAR = download/stage, but only
 *                           # after the owner authorized it (update-authorized.txt);
 *                           # ATUALIZAR = download/stage on every check, no authorization,
 *                           # and the platform restarts the server to apply (Paper)
 *   intervalo-minutos: 360  # re-check interval, minimum 30
 * </pre>
 *
 * <p>Loading is fail-safe and never throws: unreadable files, wrong types or out-of-range values
 * fall back to the safe defaults ({@link #defaults()}) per key, and an unknown {@code modo}
 * becomes {@link Mode#AVISAR}.</p>
 */
public record VoidAuthUpdateConfig(boolean enabled, Mode mode, int intervalMinutes) {

    public enum Mode {
        /** Only log a console notice when a newer release exists. */
        AVISAR,
        /** Download (and stage, when possible) the new jar, but only with a recorded owner authorization. */
        BAIXAR,
        /**
         * Download, verify and stage the new jar on every check with no authorization at all
         * ("always update, no exceptions"); the platform layer is expected to restart the server
         * to apply it (Paper does; recommended only for panels that restart automatically).
         */
        ATUALIZAR;

        /** Parses a mode name; unknown or blank values fall back to {@link #AVISAR}. */
        public static Mode parse(String value) {
            if (value == null) return AVISAR;
            return switch (value.trim().toUpperCase(java.util.Locale.ROOT)) {
                case "BAIXAR", "DOWNLOAD" -> BAIXAR;
                case "ATUALIZAR", "SEMPRE", "AUTO", "ALWAYS" -> ATUALIZAR;
                default -> AVISAR;
            };
        }
    }

    public static final boolean DEFAULT_ENABLED = true;
    public static final Mode DEFAULT_MODE = Mode.AVISAR;
    public static final int DEFAULT_INTERVAL_MINUTES = 360;
    public static final int MIN_INTERVAL_MINUTES = 30;
    public static final int MAX_INTERVAL_MINUTES = 10080; // 7 days

    private static final ObjectMapper MAPPER = new ObjectMapper(new YAMLFactory());

    public VoidAuthUpdateConfig {
        if (mode == null) mode = DEFAULT_MODE;
        intervalMinutes = Math.max(MIN_INTERVAL_MINUTES,
                Math.min(MAX_INTERVAL_MINUTES, intervalMinutes));
    }

    /** Safe defaults matching the shipped {@code config.yml}. */
    public static VoidAuthUpdateConfig defaults() {
        return new VoidAuthUpdateConfig(DEFAULT_ENABLED, DEFAULT_MODE, DEFAULT_INTERVAL_MINUTES);
    }

    /**
     * Reads the {@code atualizacao} section; any problem (missing file, invalid YAML, wrong types)
     * yields the defaults instead of throwing, so a broken file can never disable authentication.
     */
    public static VoidAuthUpdateConfig load(Path configFile) {
        Objects.requireNonNull(configFile, "configFile");
        try {
            if (!Files.isRegularFile(configFile)) return defaults();
            JsonNode root = MAPPER.readTree(configFile.toFile());
            if (root == null || !root.isObject()) return defaults();
            JsonNode section = root.path("atualizacao");
            if (!section.isObject()) return defaults();
            boolean enabled = section.path("habilitado").isBoolean()
                    ? section.path("habilitado").asBoolean() : DEFAULT_ENABLED;
            Mode mode = Mode.parse(section.path("modo").isTextual()
                    ? section.path("modo").asText() : null);
            int interval = section.path("intervalo-minutos").isIntegralNumber()
                    && section.path("intervalo-minutos").canConvertToInt()
                    ? section.path("intervalo-minutos").intValue() : DEFAULT_INTERVAL_MINUTES;
            return new VoidAuthUpdateConfig(enabled, mode, interval);
        } catch (IOException | RuntimeException ex) {
            return defaults();
        }
    }

    /** Re-check interval. */
    public Duration interval() {
        return Duration.ofMinutes(intervalMinutes);
    }

    /**
     * Runtime holder that swaps snapshots atomically, mirroring
     * {@link VoidAuthRuntimeConfig.Holder}. {@link #reload(Path)} keeps the previous snapshot
     * when the file cannot be read.
     */
    public static final class Holder {
        private final AtomicReference<VoidAuthUpdateConfig> current =
                new AtomicReference<>(defaults());

        public VoidAuthUpdateConfig current() {
            return current.get();
        }

        public void update(VoidAuthUpdateConfig config) {
            current.set(Objects.requireNonNull(config, "config"));
        }

        /** Re-reads the file; on any failure the previous snapshot stays active. */
        public VoidAuthUpdateConfig reload(Path configFile) {
            try {
                if (!Files.isRegularFile(configFile)) return current.get();
                VoidAuthUpdateConfig loaded = load(configFile);
                current.set(loaded);
                return loaded;
            } catch (RuntimeException ex) {
                return current.get();
            }
        }
    }
}
