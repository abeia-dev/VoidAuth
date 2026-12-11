package dev.voidauth.core;

import org.jspecify.annotations.NonNull;
import java.util.Objects;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;

/** Shared language selection with optional messages.yml overrides. */
public final class VoidAuthI18n {
    public static final List<String> LANGUAGES = List.of(
            "en", "pt-BR", "es", "fr", "de", "it", "nl", "pl", "ru", "uk",
            "tr", "ar", "hi", "zh-CN", "zh-TW", "ja", "ko", "vi", "id", "th");

    private final String language;
    private final String serverName;
    private final String prefixFont;
    private final String prefixColor;
    private final boolean prefixBold;
    private final Properties defaults;
    private final Properties english;
    private final JsonNode overrides;

    private VoidAuthI18n(String language, String serverName, String prefixFont, String prefixColor,
            boolean prefixBold, Properties defaults, Properties english, JsonNode overrides) {
        this.language = language;
        this.serverName = serverName;
        this.prefixFont = prefixFont;
        this.prefixColor = prefixColor;
        this.prefixBold = prefixBold;
        this.defaults = defaults;
        this.english = english;
        this.overrides = overrides;
    }

    public static VoidAuthI18n load(Path dataFolder) throws IOException {
        Files.createDirectories(dataFolder);
        Path messages = dataFolder.resolve("messages.yml");
        if (Files.notExists(messages)) copyResource("/messages.yml", messages);
        JsonNode yaml = new ObjectMapper(new YAMLFactory()).readTree(messages.toFile());
        JsonNode config = null;
        Path configFile = dataFolder.resolve("config.yml");
        if (Files.isRegularFile(configFile))
            config = new ObjectMapper(new YAMLFactory()).readTree(configFile.toFile());
        String configured = config == null ? "" : config.path("language").asText("");
        if (configured.isBlank()) configured = yaml == null ? "en" : yaml.path("language").asText("en");
        if (!LANGUAGES.contains(configured)) throw new IOException("Unsupported message language: " + configured);
        String serverName = config == null ? "" : config.path("server-name").asText("");
        if (serverName.isBlank()) serverName = "VoidAuth";
        JsonNode prefix = config == null ? null : config.path("mensagens");
        String prefixFont = prefix == null ? "minecraft:uniform"
                : prefix.path("prefixo-fonte").asText("minecraft:uniform").trim();
        String prefixColor = prefix == null ? "white"
                : prefix.path("prefixo-cor").asText("white").trim();
        if (prefixColor.isBlank()) prefixColor = "white";
        boolean prefixBold = prefix == null || prefix.path("prefixo-negrito").asBoolean(true);
        Properties selected = properties("/i18n/" + configured + ".properties");
        Properties english = configured.equals("en") ? selected : properties("/i18n/en.properties");
        return new VoidAuthI18n(configured, serverName, prefixFont, prefixColor, prefixBold,
                selected, english, yaml);
    }

    public String language() { return language; }

    /** Server display name configured in config.yml ({@code server-name}). */
    public String serverName() { return serverName; }

    /**
     * Chat prefix font configured in config.yml ({@code mensagens.prefixo-fonte}), as a
     * {@code namespace:path} font key. Blank means the game's default font.
     */
    public String prefixFont() { return prefixFont; }

    /**
     * Chat prefix color configured in config.yml ({@code mensagens.prefixo-cor}): an Adventure
     * color name (for example {@code white}) or a {@code #RRGGBB} hex value.
     */
    public String prefixColor() { return prefixColor; }

    /** Whether the chat prefix is bold ({@code mensagens.prefixo-negrito}). */
    public boolean prefixBold() { return prefixBold; }

    public @NonNull String get(String key) {
        JsonNode translated = overrides == null ? null : overrides.at("/translations/" + language + "/" + key);
        if (translated != null && translated.isTextual()) return expandServerName(translated.asText());
        JsonNode legacy = overrides == null ? null : overrides.get(key);
        if (legacy != null && legacy.isTextual()) return expandServerName(legacy.asText());
        String value = defaults.getProperty(key);
        if (value == null) value = english.getProperty(key);
        if (value == null) throw new IllegalArgumentException("Unknown message key: " + key);
        return expandServerName(value);
    }

    private @NonNull String expandServerName(String text) {
        return expandServerName(text, serverName);
    }

    /**
     * Normalizes legacy literal prefixes as well as localized colon variants. The chat prefix
     * separator is the raised {@code »} (the game's double-chevron), rendered after the styled
     * server name: {@code VoidAuth » message}.
     */
    static @NonNull String expandServerName(String text, String serverName) {
        var prefix = java.util.regex.Pattern.compile("^(?:%server_name%|VoidAuth)\\s*[:：»]\\s*")
                .matcher(text);
        String normalized = prefix.find() ? serverName + " » " + text.substring(prefix.end()) : text;
        return Objects.requireNonNull(normalized.replace("%server_name%", serverName));
    }

    public @NonNull String get(String key, String playerName) {
        return Objects.requireNonNull(get(key).replace("{player}", Objects.requireNonNull(playerName)));
    }

    /** Resolves {@code key} and substitutes every {@code {name}} placeholder afterwards. */
    public @NonNull String get(String key, java.util.Map<String, String> placeholders) {
        return substitute(get(key), placeholders);
    }

    /** Replaces every {@code {name}} placeholder in {@code text} with its value. */
    static @NonNull String substitute(String text, java.util.Map<String, String> placeholders) {
        Objects.requireNonNull(text);
        if (placeholders == null || placeholders.isEmpty()) return text;
        String result = text;
        for (java.util.Map.Entry<String, String> entry : placeholders.entrySet()) {
            result = result.replace("{" + entry.getKey() + "}", entry.getValue());
        }
        return Objects.requireNonNull(result);
    }

    /** The bundled English messages ({@code /i18n/en.properties}); the fail-safe fallback. Never null. */
    public static Properties englishProperties() {
        return EnglishHolder.PROPERTIES;
    }

    /** Lazy holder so a missing English bundle degrades to empty properties instead of throwing. */
    private static final class EnglishHolder {
        private static final Properties PROPERTIES = load();

        private static Properties load() {
            try {
                return properties("/i18n/en.properties");
            } catch (IOException ex) {
                return new Properties();
            }
        }
    }

    private static Properties properties(String resource) throws IOException {
        Properties result = new Properties();
        try (InputStream input = VoidAuthI18n.class.getResourceAsStream(resource)) {
            if (input == null) throw new IOException("Bundled language is missing: " + resource);
            result.load(new InputStreamReader(input, StandardCharsets.UTF_8));
        }
        return result;
    }

    private static void copyResource(String resource, Path target) throws IOException {
        try (InputStream input = VoidAuthI18n.class.getResourceAsStream(resource)) {
            if (input == null) throw new IOException("Bundled resource is missing: " + resource);
            Files.copy(input, target);
        }
    }
}
