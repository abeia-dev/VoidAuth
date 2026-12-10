package dev.voidauth.core;

import java.util.Map;
import java.util.Properties;
import org.jspecify.annotations.NonNull;

/**
 * Resolves translated console/admin log lines and command-result lines.
 *
 * <p>Components that write to the console receive an instance at construction time (or fall back
 * to {@link #englishOnly()} when no bundle is available). Implementations must be fail-safe: they
 * never throw. When the configured language bundle cannot provide the key, the bundled English
 * text is used, and when even that is missing the supplied {@code englishFallback} text is
 * formatted instead — so logging can never break authentication.</p>
 *
 * <p>Dynamic values (counts, versions, paths, player names) are passed as placeholders and are
 * substituted <em>after</em> translation, so word order may change freely:</p>
 *
 * <pre>{@code
 * resolver.resolve("console.update.available",
 *         Map.of("version", info.version(), "url", info.releaseUrl()),
 *         "Update available: {version} - {url}");
 * }</pre>
 */
@FunctionalInterface
public interface VoidAuthMessageResolver {

    /**
     * Resolves {@code key} with the given placeholders.
     *
     * @param key bundle key of the console message (usually under {@code console.})
     * @param placeholders values for the {@code {name}} placeholders of the message
     * @param englishFallback English text (with {@code {name}} placeholders) used when no bundle
     *                        can provide the key
     * @return the translated or fallback line with all placeholders substituted; never null
     */
    @NonNull String resolve(String key, Map<String, String> placeholders, String englishFallback);

    /** Convenience for messages without placeholders. */
    default @NonNull String resolve(String key, String englishFallback) {
        return resolve(key, Map.of(), englishFallback);
    }

    /**
     * Resolver backed by the configured i18n bundle (selected by the {@code language} key of
     * {@code config.yml}). Unknown keys or bundle problems fall back to the bundled English
     * text, then to {@code englishFallback}.
     */
    static VoidAuthMessageResolver from(VoidAuthI18n i18n) {
        String serverName;
        try {
            serverName = i18n == null || i18n.serverName() == null ? "VoidAuth" : i18n.serverName();
        } catch (Throwable ignored) {
            serverName = "VoidAuth";
        }
        VoidAuthMessageResolver english = englishOnly(serverName);
        return (key, placeholders, fallback) -> {
            if (i18n == null) return english.resolve(key, placeholders, fallback);
            try {
                return i18n.get(key, placeholders);
            } catch (Throwable ignored) {
                return english.resolve(key, placeholders, fallback);
            }
        };
    }

    /**
     * English-only resolver: reads the bundled {@code /i18n/en.properties}. Keys missing there
     * (for example while the bundles are being updated) are formatted from {@code englishFallback}.
     * {@code %server_name%} expands to the default server name {@code "VoidAuth"}.
     */
    static VoidAuthMessageResolver englishOnly() {
        return englishOnly("VoidAuth");
    }

    /** English-only resolver that expands {@code %server_name%} to the given server name. */
    private static VoidAuthMessageResolver englishOnly(String serverName) {
        Properties english = VoidAuthI18n.englishProperties();
        return (key, placeholders, fallback) -> {
            String text = english.getProperty(key);
            if (text == null) text = fallback;
            return VoidAuthI18n.substitute(VoidAuthI18n.expandServerName(text, serverName), placeholders);
        };
    }
}
