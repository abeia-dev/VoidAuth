package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The Velocity {@code proxy} section: fail-safe defaults, secret file over the inline secret. */
final class VoidAuthProxyBridgeSettingsTest {
    @TempDir Path directory;

    @Test void missingFileKeepsTheBridgeDisabledWithDefaults() {
        VoidAuthProxyBridgeSettings settings = VoidAuthProxyBridgeSettings.load(
                directory.resolve("absent.yml"), directory, null);
        assertFalse(settings.enabled());
        assertFalse(settings.isComplete());
        assertEquals("", settings.secret());
        assertEquals("login", settings.loginServer());
    }

    @Test void readsTheProxySectionAndTheSecretFileWinsOverTheInlineSecret() throws Exception {
        Path config = directory.resolve("config.yml");
        Files.writeString(config, """
                language: en
                proxy:
                  login-server: login-backend
                  ponte:
                    habilitado: true
                    segredo: 'aW5saW5l'
                    segredo-arquivo: 'secrets/bridge.txt'
                """, StandardCharsets.UTF_8);
        Path secretFile = directory.resolve("secrets").resolve("bridge.txt");
        Files.createDirectories(secretFile.getParent());
        Files.writeString(secretFile, "  ZmlsZQ==  \n", StandardCharsets.UTF_8);

        VoidAuthProxyBridgeSettings settings = VoidAuthProxyBridgeSettings.load(config, directory, null);
        assertTrue(settings.enabled());
        assertTrue(settings.isComplete());
        assertEquals("ZmlsZQ==", settings.secret());
        assertEquals("login-backend", settings.loginServer());
    }

    @Test void incompleteBridgeIsDisabledAndReadable() throws Exception {
        Path config = directory.resolve("config.yml");
        Files.writeString(config, "proxy:\n  ponte:\n    habilitado: true\n", StandardCharsets.UTF_8);
        VoidAuthProxyBridgeSettings settings = VoidAuthProxyBridgeSettings.load(config, directory, null);
        assertTrue(settings.enabled());
        assertFalse(settings.isComplete());
        assertEquals("login", settings.loginServer());
    }

    @Test void aBrokenFileFallsBackToDisabled() throws Exception {
        Path config = directory.resolve("config.yml");
        Files.writeString(config, "proxy: [not, a, mapping]\n", StandardCharsets.UTF_8);
        VoidAuthProxyBridgeSettings settings = VoidAuthProxyBridgeSettings.load(config, directory, null);
        assertFalse(settings.enabled());
        assertFalse(settings.isComplete());
        assertEquals("", settings.secret());
    }
}
