package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthPrefixStyleTest {
    @TempDir Path directory;

    @Test void prefixStyleDefaultsWhenSectionIsAbsent() throws Exception {
        Files.writeString(directory.resolve("config.yml"), "language: en\n", StandardCharsets.UTF_8);
        var messages = VoidAuthI18n.load(directory);
        assertEquals("minecraft:uniform", messages.prefixFont());
        assertEquals("white", messages.prefixColor());
        assertTrue(messages.prefixBold());
    }

    @Test void prefixStyleComesFromConfigSection() throws Exception {
        Files.writeString(directory.resolve("config.yml"), """
                language: en
                mensagens:
                  prefixo-fonte: "minecraft:alt"
                  prefixo-cor: "gold"
                  prefixo-negrito: false
                """, StandardCharsets.UTF_8);
        var messages = VoidAuthI18n.load(directory);
        assertEquals("minecraft:alt", messages.prefixFont());
        assertEquals("gold", messages.prefixColor());
        assertFalse(messages.prefixBold());

        Files.writeString(directory.resolve("config.yml"), """
                language: en
                mensagens:
                  prefixo-cor: "#FF8800"
                """, StandardCharsets.UTF_8);
        var hex = VoidAuthI18n.load(directory);
        assertEquals("#FF8800", hex.prefixColor());
        assertEquals("minecraft:uniform", hex.prefixFont());
        assertTrue(hex.prefixBold());
    }

    @Test void chatPrefixUsesTheRaisedChevronSeparator() throws Exception {
        Files.writeString(directory.resolve("config.yml"), "language: en\nserver-name: VoidCraft\n",
                StandardCharsets.UTF_8);
        var messages = VoidAuthI18n.load(directory);
        assertTrue(messages.get("authenticated").startsWith("VoidCraft » "), messages.get("authenticated"));
        assertEquals("VoidAuth » x", VoidAuthI18n.expandServerName("%server_name%: x", "VoidAuth"));
        assertEquals("VoidAuth » x", VoidAuthI18n.expandServerName("VoidAuth: x", "VoidAuth"));
    }

    @Test void everyConfigTemplateShipsThePrefixSection() throws Exception {
        for (String language : VoidAuthI18n.LANGUAGES) {
            String resource = language.equals("pt-BR") ? "/config.yml" : "/config-" + language + ".yml";
            try (InputStream input = VoidAuthPrefixStyleTest.class.getResourceAsStream(resource)) {
                assertNotNull(input, resource);
                String text = new String(input.readAllBytes(), StandardCharsets.UTF_8);
                assertTrue(text.contains("prefixo-fonte:"), resource);
                assertTrue(text.contains("prefixo-cor:"), resource);
                assertTrue(text.contains("prefixo-negrito:"), resource);
            }
        }
    }
}
