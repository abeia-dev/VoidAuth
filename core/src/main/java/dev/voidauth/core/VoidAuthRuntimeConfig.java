package dev.voidauth.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.fasterxml.jackson.databind.node.MissingNode;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

/**
 * Unified runtime settings shared by every platform adapter.
 *
 * <p>The configuration is an immutable snapshot of {@code config.yml}. Loading never mutates existing
 * state: a failed reload keeps the previous snapshot active, and a successful reload publishes the new
 * snapshot atomically through {@link Holder}. Readers therefore never observe a partially applied
 * configuration.</p>
 *
 * <p>Supported keys:</p>
 * <ul>
 *   <li>{@code authentication.login-timeout-seconds}</li>
 *   <li>{@code authentication.success-sound}</li>
 *   <li>{@code authentication.auto-login-offline}</li>
 *   <li>{@code authentication.require-admin-2fa}</li>
 *   <li>{@code authentication.waiting-world}</li>
 *   <li>{@code authentication.invulnerability-seconds}</li>
 *   <li>{@code authentication.rate-limit.maximum-failures}</li>
 *   <li>{@code authentication.rate-limit.window-seconds}</li>
 *   <li>{@code authentication.rate-limit.cooldown-seconds}</li>
 *   <li>{@code connections.maximum-per-ip}</li>
 *   <li>{@code sessoes.piratas}</li>
 * </ul>
 */
public record VoidAuthRuntimeConfig(int loginTimeoutSeconds, String successSound,
        int maximumFailures, int windowSeconds, int cooldownSeconds, int maximumPerIp,
        boolean autoLoginOffline, boolean pirateSessions, boolean waitingWorld, int invulnerabilitySeconds,
        boolean requireAdmin2fa) {

    public static final int DEFAULT_LOGIN_TIMEOUT_SECONDS = 45;
    public static final String DEFAULT_SUCCESS_SOUND = "minecraft:entity.player.levelup";
    public static final boolean DEFAULT_AUTO_LOGIN_OFFLINE = true;
    public static final boolean DEFAULT_PIRATE_SESSIONS = true;
    public static final boolean DEFAULT_WAITING_WORLD = true;
    public static final int DEFAULT_INVULNERABILITY_SECONDS = 3;
    public static final int DEFAULT_MAXIMUM_FAILURES = 1;
    public static final int DEFAULT_WINDOW_SECONDS = 300;
    public static final int DEFAULT_COOLDOWN_SECONDS = 1;
    public static final int DEFAULT_MAXIMUM_PER_IP = 5;

    public static final int MIN_LOGIN_TIMEOUT_SECONDS = 5;
    public static final int MAX_LOGIN_TIMEOUT_SECONDS = 3600;
    public static final int MIN_MAXIMUM_FAILURES = 1;
    public static final int MAX_MAXIMUM_FAILURES = 100;
    public static final int MIN_WINDOW_SECONDS = 1;
    public static final int MAX_WINDOW_SECONDS = 86400;
    public static final int MIN_COOLDOWN_SECONDS = 1;
    public static final int MAX_COOLDOWN_SECONDS = 86400;
    public static final int MIN_MAXIMUM_PER_IP = 1;
    public static final int MAX_MAXIMUM_PER_IP = 1000;

    private static final int MAX_SOUND_LENGTH = 128;
    private static final Pattern NAMESPACED_SOUND = Pattern.compile("[A-Za-z0-9_.-]+:[A-Za-z0-9_./-]+");
    private static final Pattern LEGACY_SOUND = Pattern.compile("[A-Za-z0-9_]+");

    /** Shared mapper; Jackson mappers are thread safe once configured. */
    private static final ObjectMapper MAPPER = new ObjectMapper(new YAMLFactory());

    /** Source-compatible constructor: the offline auto-login grant defaults to enabled. */
    public VoidAuthRuntimeConfig(int loginTimeoutSeconds, String successSound,
            int maximumFailures, int windowSeconds, int cooldownSeconds, int maximumPerIp) {
        this(loginTimeoutSeconds, successSound, maximumFailures, windowSeconds, cooldownSeconds,
                maximumPerIp, DEFAULT_AUTO_LOGIN_OFFLINE, DEFAULT_PIRATE_SESSIONS);
    }

    /** Source-compatible constructor: {@code sessoes.piratas} keeps its default (enabled). */
    public VoidAuthRuntimeConfig(int loginTimeoutSeconds, String successSound,
            int maximumFailures, int windowSeconds, int cooldownSeconds, int maximumPerIp,
            boolean autoLoginOffline) {
        this(loginTimeoutSeconds, successSound, maximumFailures, windowSeconds, cooldownSeconds,
                maximumPerIp, autoLoginOffline, DEFAULT_PIRATE_SESSIONS);
    }

    public VoidAuthRuntimeConfig(int loginTimeoutSeconds, String successSound,
            int maximumFailures, int windowSeconds, int cooldownSeconds, int maximumPerIp,
            boolean autoLoginOffline, boolean pirateSessions) {
        this(loginTimeoutSeconds, successSound, maximumFailures, windowSeconds, cooldownSeconds,
                maximumPerIp, autoLoginOffline, pirateSessions, DEFAULT_WAITING_WORLD, DEFAULT_INVULNERABILITY_SECONDS);
    }

    public VoidAuthRuntimeConfig(int loginTimeoutSeconds, String successSound,
            int maximumFailures, int windowSeconds, int cooldownSeconds, int maximumPerIp,
            boolean autoLoginOffline, boolean pirateSessions, boolean waitingWorld, int invulnerabilitySeconds) {
        this(loginTimeoutSeconds, successSound, maximumFailures, windowSeconds, cooldownSeconds, maximumPerIp,
                autoLoginOffline, pirateSessions, waitingWorld, invulnerabilitySeconds, false);
    }

    public VoidAuthRuntimeConfig {
        if (loginTimeoutSeconds < MIN_LOGIN_TIMEOUT_SECONDS || loginTimeoutSeconds > MAX_LOGIN_TIMEOUT_SECONDS) {
            throw new IllegalArgumentException("login timeout must be between " + MIN_LOGIN_TIMEOUT_SECONDS
                    + " and " + MAX_LOGIN_TIMEOUT_SECONDS + " seconds");
        }
        successSound = validateSound(successSound);
        if (maximumFailures < MIN_MAXIMUM_FAILURES || maximumFailures > MAX_MAXIMUM_FAILURES) {
            throw new IllegalArgumentException("maximum failures must be between " + MIN_MAXIMUM_FAILURES
                    + " and " + MAX_MAXIMUM_FAILURES);
        }
        if (windowSeconds < MIN_WINDOW_SECONDS || windowSeconds > MAX_WINDOW_SECONDS) {
            throw new IllegalArgumentException("rate limit window must be between " + MIN_WINDOW_SECONDS
                    + " and " + MAX_WINDOW_SECONDS + " seconds");
        }
        if (cooldownSeconds < MIN_COOLDOWN_SECONDS || cooldownSeconds > MAX_COOLDOWN_SECONDS) {
            throw new IllegalArgumentException("rate limit cooldown must be between " + MIN_COOLDOWN_SECONDS
                    + " and " + MAX_COOLDOWN_SECONDS + " seconds");
        }
        if (maximumPerIp < MIN_MAXIMUM_PER_IP || maximumPerIp > MAX_MAXIMUM_PER_IP) {
            throw new IllegalArgumentException("maximum connections per ip must be between " + MIN_MAXIMUM_PER_IP
                    + " and " + MAX_MAXIMUM_PER_IP);
        }
        if (invulnerabilitySeconds < 0 || invulnerabilitySeconds > 3600) {
            throw new IllegalArgumentException("authentication.invulnerability-seconds must be between 0 and 3600");
        }
    }

    /** Returns the built-in defaults, matching the shipped {@code config.yml}. */
    public static VoidAuthRuntimeConfig defaults() {
        return new VoidAuthRuntimeConfig(DEFAULT_LOGIN_TIMEOUT_SECONDS, DEFAULT_SUCCESS_SOUND,
                DEFAULT_MAXIMUM_FAILURES, DEFAULT_WINDOW_SECONDS, DEFAULT_COOLDOWN_SECONDS,
                DEFAULT_MAXIMUM_PER_IP, DEFAULT_AUTO_LOGIN_OFFLINE, DEFAULT_PIRATE_SESSIONS);
    }

    /**
     * Loads and validates the runtime settings from a YAML file.
     *
     * @param configFile path of the YAML file to read
     * @return an immutable snapshot with every unsupported or missing key replaced by its default
     * @throws IOException when the file cannot be read, is not a mapping, or holds an invalid value
     */
    public static VoidAuthRuntimeConfig load(Path configFile) throws IOException {
        Objects.requireNonNull(configFile, "configFile");
        JsonNode root = MAPPER.readTree(configFile.toFile());
        if (root == null || root.isMissingNode()) root = MAPPER.createObjectNode();
        if (!root.isObject()) throw new IOException("VoidAuth configuration must be a mapping");

        JsonNode authentication = section(root, "authentication", "authentication");
        JsonNode rateLimit = section(authentication, "rate-limit", "authentication.rate-limit");
        JsonNode connections = section(root, "connections", "connections");

        int loginTimeout = readInt(authentication, "login-timeout-seconds", DEFAULT_LOGIN_TIMEOUT_SECONDS,
                "authentication.login-timeout-seconds");
        String sound = readString(authentication, "success-sound", DEFAULT_SUCCESS_SOUND,
                "authentication.success-sound");
        boolean autoLoginOffline = readBoolean(authentication, "auto-login-offline",
                DEFAULT_AUTO_LOGIN_OFFLINE, "authentication.auto-login-offline");
        boolean requireAdmin2fa = readBoolean(authentication, "require-admin-2fa", false,
                "authentication.require-admin-2fa");
        boolean waitingWorld = readBoolean(authentication, "waiting-world",
                DEFAULT_WAITING_WORLD, "authentication.waiting-world");
        int invulnerabilitySeconds = readInt(authentication, "invulnerability-seconds",
                DEFAULT_INVULNERABILITY_SECONDS, "authentication.invulnerability-seconds");
        // Fail-safe by design: a missing, non-mapping or non-boolean value keeps pirate sessions
        // enabled, so a broken config can never silently lock players out of automatic login.
        JsonNode sessoes = root.path("sessoes");
        if (!sessoes.isObject()) sessoes = MissingNode.getInstance();
        boolean pirateSessions = readBooleanOrDefault(sessoes, "piratas", DEFAULT_PIRATE_SESSIONS);
        int maximumFailures = readInt(rateLimit, "maximum-failures", DEFAULT_MAXIMUM_FAILURES,
                "authentication.rate-limit.maximum-failures");
        int window = readInt(rateLimit, "window-seconds", DEFAULT_WINDOW_SECONDS,
                "authentication.rate-limit.window-seconds");
        int cooldown = readInt(rateLimit, "cooldown-seconds", DEFAULT_COOLDOWN_SECONDS,
                "authentication.rate-limit.cooldown-seconds");
        int maximumPerIp = readInt(connections, "maximum-per-ip", DEFAULT_MAXIMUM_PER_IP,
                "connections.maximum-per-ip");

        try {
            return new VoidAuthRuntimeConfig(loginTimeout, sound, maximumFailures, window, cooldown,
                    maximumPerIp, autoLoginOffline, pirateSessions, waitingWorld, invulnerabilitySeconds, requireAdmin2fa);
        } catch (IllegalArgumentException ex) {
            throw new IOException("Invalid VoidAuth runtime configuration: " + ex.getMessage(), ex);
        }
    }

    /** True when the success sound is disabled. */
    public boolean successSoundEnabled() {
        return !"NONE".equalsIgnoreCase(successSound);
    }

    /** Time allowed to register or log in after joining. */
    public Duration loginTimeout() {
        return Duration.ofSeconds(loginTimeoutSeconds);
    }

    /** Period over which authentication failures are counted. */
    public Duration rateLimitWindow() {
        return Duration.ofSeconds(windowSeconds);
    }

    /** Delay applied after the failure threshold is reached. */
    public Duration rateLimitCooldown() {
        return Duration.ofSeconds(cooldownSeconds);
    }

    /** Creates a rate limiter configured with this snapshot. */
    public VoidAuthRateLimiter newRateLimiter(Clock clock) {
        return new VoidAuthRateLimiter(Objects.requireNonNull(clock, "clock"), rateLimitWindow(),
                rateLimitCooldown(), maximumFailures);
    }

    /** Creates a connection limiter configured with this snapshot. */
    public VoidAuthConnectionLimiter newConnectionLimiter() {
        return new VoidAuthConnectionLimiter(maximumPerIp);
    }

    private static JsonNode section(JsonNode parent, String key, String path) throws IOException {
        JsonNode node = parent.path(key);
        if (node.isMissingNode()) return MissingNode.getInstance();
        if (!node.isObject()) throw new IOException(path + " must be a mapping");
        return node;
    }

    private static int readInt(JsonNode parent, String key, int defaultValue, String path) throws IOException {
        JsonNode node = parent.path(key);
        if (node.isMissingNode()) return defaultValue;
        if (!node.isIntegralNumber()) throw new IOException(path + " must be an integer");
        if (!node.canConvertToInt()) throw new IOException(path + " is out of range");
        return node.intValue();
    }

    private static String readString(JsonNode parent, String key, String defaultValue, String path)
            throws IOException {
        JsonNode node = parent.path(key);
        if (node.isMissingNode()) return defaultValue;
        if (!node.isTextual()) throw new IOException(path + " must be text");
        return node.textValue();
    }

    private static boolean readBoolean(JsonNode parent, String key, boolean defaultValue, String path)
            throws IOException {
        JsonNode node = parent.path(key);
        if (node.isMissingNode()) return defaultValue;
        if (!node.isBoolean()) throw new IOException(path + " must be true or false");
        return node.booleanValue();
    }

    /** Fail-safe boolean read: anything that is not a real boolean falls back to the default. */
    private static boolean readBooleanOrDefault(JsonNode parent, String key, boolean defaultValue) {
        JsonNode node = parent.path(key);
        if (!node.isBoolean()) return defaultValue;
        return node.booleanValue();
    }

    private static String validateSound(String sound) {
        if (sound == null) throw new IllegalArgumentException("success sound must not be null");
        String value = sound.trim();
        if (value.isEmpty()) throw new IllegalArgumentException("success sound must not be blank");
        if (value.length() > MAX_SOUND_LENGTH) {
            throw new IllegalArgumentException("success sound must be at most " + MAX_SOUND_LENGTH + " characters");
        }
        if ("NONE".equalsIgnoreCase(value)) return "NONE";
        if (!NAMESPACED_SOUND.matcher(value).matches() && !LEGACY_SOUND.matcher(value).matches()) {
            throw new IllegalArgumentException("success sound is not a valid resource key or sound name");
        }
        return value;
    }

    /**
     * Runtime holder that swaps configuration snapshots atomically.
     *
     * <p>{@link #reload(Path)} only replaces the active snapshot after the new file has been read and
     * validated, so an invalid file leaves the running configuration untouched.</p>
     */
    public static final class Holder {
        private final AtomicReference<VoidAuthRuntimeConfig> current =
                new AtomicReference<>(VoidAuthRuntimeConfig.defaults());

        /** The currently active snapshot. */
        public VoidAuthRuntimeConfig current() {
            return current.get();
        }

        /** Replaces the active snapshot with an already validated configuration. */
        public void update(VoidAuthRuntimeConfig config) {
            current.set(Objects.requireNonNull(config, "config"));
        }

        /**
         * Reads, validates and atomically publishes a new snapshot.
         *
         * @throws IOException when the file is invalid; the previous snapshot stays active
         */
        public VoidAuthRuntimeConfig reload(Path configFile) throws IOException {
            VoidAuthRuntimeConfig loaded = VoidAuthRuntimeConfig.load(configFile);
            current.set(loaded);
            return loaded;
        }
    }
}
