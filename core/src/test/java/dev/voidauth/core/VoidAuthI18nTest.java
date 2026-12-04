/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthI18nTest {
    @TempDir Path directory;

    @Test void allTwentyLanguagesHaveTheSameKeys() throws Exception {
        Properties english = resource("en");
        assertEquals(20, VoidAuthI18n.LANGUAGES.size());
        for (String language : VoidAuthI18n.LANGUAGES) {
            Properties translated = resource(language);
            assertEquals(english.keySet(), translated.keySet(), language);
            for (String key : english.stringPropertyNames())
                assertFalse(translated.getProperty(key).isBlank(), language + "/" + key);
        }
    }

    @Test void configSelectsLanguageAndYamlOverridesIt() throws Exception {
        Files.writeString(directory.resolve("config.yml"), "language: fr\n", StandardCharsets.UTF_8);
        var french = VoidAuthI18n.load(directory);
        assertEquals("fr", french.language());
        assertEquals("Récupération", french.get("dialog-recovery-button"));
        Files.writeString(directory.resolve("messages.yml"), "language: fr\ntranslations:\n  fr:\n    authenticated: 'Customisé'\n",
                StandardCharsets.UTF_8);
        assertEquals("Customisé", VoidAuthI18n.load(directory).get("authenticated"));
        Files.writeString(directory.resolve("config.yml"), "language: zh-CN\n", StandardCharsets.UTF_8);
        assertEquals("恢复", VoidAuthI18n.load(directory).get("dialog-recovery-button"));
        Files.writeString(directory.resolve("config.yml"), "language: invalid\n", StandardCharsets.UTF_8);
        assertThrows(Exception.class, () -> VoidAuthI18n.load(directory));
    }

    @Test void serverNameReplacesPlaceholderInEveryMessage() throws Exception {
        Files.writeString(directory.resolve("config.yml"), "language: en\nserver-name: VoidCraft\n",
                StandardCharsets.UTF_8);
        Files.writeString(directory.resolve("messages.yml"),
                "language: en\ntranslations:\n  en:\n    login-title: '&6Bem-vindo ao %server_name%'\n",
                StandardCharsets.UTF_8);
        var messages = VoidAuthI18n.load(directory);
        assertEquals("VoidCraft", messages.serverName());
        assertEquals("&6Bem-vindo ao VoidCraft", messages.get("login-title"));
        Files.writeString(directory.resolve("config.yml"), "language: en\n", StandardCharsets.UTF_8);
        Files.writeString(directory.resolve("messages.yml"), "language: en\n", StandardCharsets.UTF_8);
        assertEquals("VoidAuth", VoidAuthI18n.load(directory).serverName());
    }

    private static Properties resource(String language) throws Exception {
        Properties properties = new Properties();
        try (var input = VoidAuthI18n.class.getResourceAsStream("/i18n/" + language + ".properties")) {
            assertNotNull(input, language);
            properties.load(new InputStreamReader(input, StandardCharsets.UTF_8));
        }
        return properties;
    }
}
