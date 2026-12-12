package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Tests for {@link VoidAuthMessageResolver}: console/admin lines are resolved through the
 * configured language bundle, with a fail-safe English fallback that never throws.
 */
final class VoidAuthMessageResolverTest {
    @TempDir Path directory;

    @Test void englishOnlyUsesTheBundledEnglishTextAndExpandsTheServerName() {
        // console.* keys live in the bundles with a %server_name% prefix; the English-only
        // resolver expands it to the default server name "VoidAuth".
        VoidAuthMessageResolver resolver = VoidAuthMessageResolver.englishOnly();
        assertEquals("Latest version is 0.1.2 (you are on 0.1.1): https://example.invalid/rel",
                resolver.resolve("console.update.available",
                        Map.of("version", "0.1.2", "current", "0.1.1", "url", "https://example.invalid/rel"),
                        "not the bundled update message"));
        assertEquals("VoidAuth » IP blocklist loaded with 68886 networks from 5 source(s).",
                resolver.resolve("console.blocklist.loaded",
                        Map.of("count", "68886", "sources", "5"),
                        "not the bundled blocklist message"));
    }

    @Test void englishOnlyFormatsTheSuppliedFallbackForKeysMissingFromTheBundle() {
        VoidAuthMessageResolver resolver = VoidAuthMessageResolver.englishOnly();
        assertEquals("Custom: 7",
                resolver.resolve("console.key.absent.from.bundles", Map.of("n", "7"), "Custom: {n}"));
    }

    @Test void englishOnlyUsesTheBundledEnglishTextWhenTheKeyExists() throws Exception {
        // "authenticated" is an existing bundled key: en.properties wins over the fallback.
        assertEquals("VoidAuth » authenticated.",
                VoidAuthMessageResolver.englishOnly().resolve("authenticated",
                        "some fallback that must be ignored"));
        // a configured server name replaces %server_name% in the bundled English text
        Files.writeString(directory.resolve("config.yml"), "language: en\nserver-name: VoidCraft\n", StandardCharsets.UTF_8);
        Files.writeString(directory.resolve("messages.yml"), "language: en\n", StandardCharsets.UTF_8);
        assertEquals("VoidCraft » authenticated.",
                VoidAuthMessageResolver.from(VoidAuthI18n.load(directory))
                        .resolve("authenticated", "some fallback that must be ignored"));
    }

    @Test void fromI18nResolvesThroughTheConfiguredLanguageAndReordersPlaceholders() throws Exception {
        Files.writeString(directory.resolve("config.yml"), "language: pt-BR\n", StandardCharsets.UTF_8);
        Files.writeString(directory.resolve("messages.yml"), String.join("\n",
                "language: pt-BR",
                "translations:",
                "  pt-BR:",
                "    console.update.available: 'Disponível: {url} (versão {version})'",
                "    console.blocklist.loaded: 'Bloqueio carregado com {count} redes de {sources} fontes.'",
                ""), StandardCharsets.UTF_8);
        VoidAuthMessageResolver resolver = VoidAuthMessageResolver.from(VoidAuthI18n.load(directory));
        assertEquals("Disponível: https://example.invalid/rel (versão 0.1.2)",
                resolver.resolve("console.update.available",
                        Map.of("version", "0.1.2", "url", "https://example.invalid/rel"),
                        "Update available: {version} - {url}"));
        assertEquals("Bloqueio carregado com 68886 redes de 5 fontes.",
                resolver.resolve("console.blocklist.loaded",
                        Map.of("count", "68886", "sources", "5"),
                        "VoidAuth: IP blocklist loaded with {count} networks from {sources} source(s)."));
    }

    @Test void fromI18nFallsBackToEnglishForKeysTheBundleDoesNotHave() throws Exception {
        Files.writeString(directory.resolve("config.yml"), "language: pt-BR\n", StandardCharsets.UTF_8);
        Files.writeString(directory.resolve("messages.yml"), "language: pt-BR\n", StandardCharsets.UTF_8);
        VoidAuthMessageResolver resolver = VoidAuthMessageResolver.from(VoidAuthI18n.load(directory));
        assertEquals("Update available: 0.1.2 - https://example.invalid/rel",
                resolver.resolve("console.key.absent.from.bundles",
                        Map.of("version", "0.1.2", "url", "https://example.invalid/rel"),
                        "Update available: {version} - {url}"));
    }

    @Test void fromI18nUsesTheBundledPortugueseConsoleMessage() throws Exception {
        Files.writeString(directory.resolve("config.yml"), "language: pt-BR\nserver-name: VoidCraft\n",
                StandardCharsets.UTF_8);
        VoidAuthMessageResolver resolver = VoidAuthMessageResolver.from(VoidAuthI18n.load(directory));
        assertEquals("VoidCraft » lista de bloqueio de IP carregada com 12 redes de 3 fontes.",
                resolver.resolve("console.blocklist.loaded", Map.of("count", "12", "sources", "3"),
                        "not the bundled blocklist message"));
    }

    @Test void resolverNeverThrowsEvenWithoutABundle() {
        VoidAuthMessageResolver resolver = VoidAuthMessageResolver.from(null);
        assertEquals("Installed version: 0.1.1",
                resolver.resolve("console.update.status-installed", Map.of("version", "0.1.1"),
                        "Installed version: {version}"));
        assertEquals("plain", resolver.resolve("console.anything.missing", "plain"));
        assertEquals("a b", resolver.resolve("k", Map.of("x", "a", "y", "b"), "{x} {y}"));
    }

    @Test void i18nGetSubstitutesPlaceholdersAfterTranslation() throws Exception {
        Files.writeString(directory.resolve("config.yml"), "language: en\n", StandardCharsets.UTF_8);
        Files.writeString(directory.resolve("messages.yml"), String.join("\n",
                "language: en",
                "translations:",
                "  en:",
                "    console.test.reorder: '{b} then {a}'",
                ""), StandardCharsets.UTF_8);
        VoidAuthI18n i18n = VoidAuthI18n.load(directory);
        assertEquals("second then first", i18n.get("console.test.reorder", Map.of("a", "first", "b", "second")));
    }

    @Test void englishPropertiesIsNeverNullAndCarriesTheBundledEnglish() {
        assertNotNull(VoidAuthI18n.englishProperties());
        assertEquals("%server_name%: authenticated.", VoidAuthI18n.englishProperties().getProperty("authenticated"));
    }
}
