package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Tests for the {@code elyby:} config section loader (fail-safe defaults). */
final class VoidAuthElyByConfigTest {
    @TempDir Path directory;

    private Path write(String yaml) throws Exception {
        Path config = directory.resolve("config-" + Math.abs(yaml.hashCode()) + ".yml");
        Files.writeString(config, yaml, StandardCharsets.UTF_8);
        return config;
    }

    @Test void missingSectionDisablesElyBy() throws Exception {
        var config = VoidAuthElyByConfig.load(write("language: pt-BR\n"));
        assertFalse(config.enabled());
        assertEquals(VoidAuthElyByConfig.DEFAULT_BASE_URL, config.baseUri().toString());
        assertEquals(VoidAuthElyByConfig.DEFAULT_CONNECT_TIMEOUT, config.connectTimeout());
        assertEquals(VoidAuthElyByConfig.DEFAULT_REQUEST_TIMEOUT, config.requestTimeout());
    }

    @Test void unreadableFileDisablesElyBy() {
        assertFalse(VoidAuthElyByConfig.load(directory.resolve("does-not-exist.yml")).enabled());
    }

    @Test void enabledSectionDerivesTheMojangCompatibleEndpoints() throws Exception {
        var config = VoidAuthElyByConfig.load(write("""
                elyby:
                  habilitado: true
                  url-base: https://authserver.ely.by
                  tempo-conexao-segundos: 2
                  tempo-resposta-segundos: 4
                """));
        assertTrue(config.enabled());
        assertEquals(URI.create("https://authserver.ely.by"), config.baseUri());
        // Ely.by has no /session/minecraft namespace (feature.no_mojang_namespace).
        assertEquals(URI.create("https://authserver.ely.by/api/users/profiles/minecraft/"), config.profileBase());
        assertEquals(URI.create("https://authserver.ely.by/session/hasJoined"), config.sessionEndpoint());
        assertEquals(Duration.ofSeconds(2), config.connectTimeout());
        assertEquals(Duration.ofSeconds(4), config.requestTimeout());
    }

    @Test void defaultsAndClampingApply() throws Exception {
        var config = VoidAuthElyByConfig.load(write("elyby:\n  habilitado: true\n"));
        assertTrue(config.enabled());
        assertEquals(URI.create("https://authserver.ely.by"), config.baseUri());
        assertEquals(Duration.ofSeconds(3), config.connectTimeout());
        assertEquals(Duration.ofSeconds(5), config.requestTimeout());

        var clamped = VoidAuthElyByConfig.load(write("""
                elyby:
                  habilitado: true
                  tempo-conexao-segundos: 999
                  tempo-resposta-segundos: 0
                """));
        assertEquals(Duration.ofSeconds(30), clamped.connectTimeout());
        assertEquals(Duration.ofSeconds(1), clamped.requestTimeout());
    }

    @Test void insecureBaseUrlsAreRejected() throws Exception {
        assertFalse(VoidAuthElyByConfig.load(write(
                "elyby:\n  habilitado: true\n  url-base: http://authserver.example.com\n")).enabled());
        assertFalse(VoidAuthElyByConfig.load(write(
                "elyby:\n  habilitado: true\n  url-base: ftp://example.com\n")).enabled());
        assertFalse(VoidAuthElyByConfig.load(write(
                "elyby:\n  habilitado: true\n  url-base: 'not a uri'\n")).enabled());
        // Loopback plain HTTP is allowed for local test stubs.
        assertTrue(VoidAuthElyByConfig.load(write(
                "elyby:\n  habilitado: true\n  url-base: http://127.0.0.1:8080\n")).enabled());
        assertTrue(VoidAuthElyByConfig.isSecureBase(URI.create("https://anything.example.com")));
        assertFalse(VoidAuthElyByConfig.isSecureBase(URI.create("http://8.8.8.8")));
    }
}
