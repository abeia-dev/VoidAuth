package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthRuntimeConfigTest {
    @TempDir Path directory;

    @Test void loadsDefaultsWhenKeysAreMissing() throws Exception {
        var config = VoidAuthRuntimeConfig.load(write("language: pt-BR\n"));
        assertEquals(45, config.loginTimeoutSeconds());
        assertEquals("minecraft:entity.player.levelup", config.successSound());
        assertEquals(1, config.maximumFailures());
        assertEquals(300, config.windowSeconds());
        assertEquals(1, config.cooldownSeconds());
        assertEquals(5, config.maximumPerIp());
        assertTrue(config.autoLoginOffline());
    }

    @Test void defaultsFactoryMatchesShippedValues() {
        var config = VoidAuthRuntimeConfig.defaults();
        assertEquals(VoidAuthRuntimeConfig.DEFAULT_LOGIN_TIMEOUT_SECONDS, config.loginTimeoutSeconds());
        assertEquals(VoidAuthRuntimeConfig.DEFAULT_SUCCESS_SOUND, config.successSound());
        assertEquals(VoidAuthRuntimeConfig.DEFAULT_AUTO_LOGIN_OFFLINE, config.autoLoginOffline());
        assertEquals(VoidAuthRuntimeConfig.DEFAULT_MAXIMUM_FAILURES, config.maximumFailures());
        assertEquals(VoidAuthRuntimeConfig.DEFAULT_WINDOW_SECONDS, config.windowSeconds());
        assertEquals(VoidAuthRuntimeConfig.DEFAULT_COOLDOWN_SECONDS, config.cooldownSeconds());
        assertEquals(VoidAuthRuntimeConfig.DEFAULT_MAXIMUM_PER_IP, config.maximumPerIp());
    }

    @Test void loadsCustomValues() throws Exception {
        var config = VoidAuthRuntimeConfig.load(write("""
                authentication:
                  login-timeout-seconds: 120
                  success-sound: minecraft:block.note_block.pling
                  auto-login-offline: false
                  rate-limit:
                    maximum-failures: 7
                    window-seconds: 600
                    cooldown-seconds: 90
                connections:
                  maximum-per-ip: 12
                """));
        assertEquals(120, config.loginTimeoutSeconds());
        assertEquals("minecraft:block.note_block.pling", config.successSound());
        assertFalse(config.autoLoginOffline());
        assertEquals(7, config.maximumFailures());
        assertEquals(600, config.windowSeconds());
        assertEquals(90, config.cooldownSeconds());
        assertEquals(12, config.maximumPerIp());
    }

    @Test void disablesSuccessSound() throws Exception {
        var config = VoidAuthRuntimeConfig.load(write("authentication:\n  success-sound: NONE\n"));
        assertEquals("NONE", config.successSound());
        assertFalse(config.successSoundEnabled());
    }

    @Test void rejectsInvalidTypes() {
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication:\n  login-timeout-seconds: soon\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication:\n  success-sound: 42\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication:\n  rate-limit:\n    maximum-failures: 3.5\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("connections:\n  maximum-per-ip: many\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication: not-a-mapping\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication:\n  rate-limit: not-a-mapping\n")));
    }

    @Test void rejectsOutOfRangeValues() {
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication:\n  login-timeout-seconds: 4\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication:\n  login-timeout-seconds: 3601\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication:\n  rate-limit:\n    maximum-failures: 0\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication:\n  rate-limit:\n    maximum-failures: 101\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication:\n  rate-limit:\n    window-seconds: 0\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication:\n  rate-limit:\n    window-seconds: 86401\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication:\n  rate-limit:\n    cooldown-seconds: 0\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("authentication:\n  rate-limit:\n    cooldown-seconds: 86401\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("connections:\n  maximum-per-ip: 0\n")));
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(
                write("connections:\n  maximum-per-ip: 1001\n")));
    }

    @Test void acceptsRangeBoundaries() throws Exception {
        var minimum = VoidAuthRuntimeConfig.load(write("""
                authentication:
                  login-timeout-seconds: 5
                  rate-limit:
                    maximum-failures: 1
                    window-seconds: 1
                    cooldown-seconds: 1
                connections:
                  maximum-per-ip: 1
                """));
        assertEquals(5, minimum.loginTimeoutSeconds());
        assertEquals(1, minimum.maximumFailures());
        assertEquals(1, minimum.windowSeconds());
        assertEquals(1, minimum.cooldownSeconds());
        assertEquals(1, minimum.maximumPerIp());

        var maximum = VoidAuthRuntimeConfig.load(write("""
                authentication:
                  login-timeout-seconds: 3600
                  rate-limit:
                    maximum-failures: 100
                    window-seconds: 86400
                    cooldown-seconds: 86400
                connections:
                  maximum-per-ip: 1000
                """));
        assertEquals(3600, maximum.loginTimeoutSeconds());
        assertEquals(100, maximum.maximumFailures());
        assertEquals(86400, maximum.windowSeconds());
        assertEquals(86400, maximum.cooldownSeconds());
        assertEquals(1000, maximum.maximumPerIp());
    }

    @Test void holderKeepsPreviousSnapshotWhenReloadFails() throws Exception {
        var holder = new VoidAuthRuntimeConfig.Holder();
        Path config = write("authentication:\n  login-timeout-seconds: 90\n");
        holder.reload(config);
        assertEquals(90, holder.current().loginTimeoutSeconds());

        Files.writeString(config, "authentication:\n  login-timeout-seconds: 9999\n");
        assertThrows(IOException.class, () -> holder.reload(config));
        assertEquals(90, holder.current().loginTimeoutSeconds());

        Files.writeString(config, "authentication:\n  login-timeout-seconds: 60\n");
        holder.reload(config);
        assertEquals(60, holder.current().loginTimeoutSeconds());
    }

    @Test void configurationIsImmutable() {
        var config = VoidAuthRuntimeConfig.defaults();
        assertEquals(config, VoidAuthRuntimeConfig.defaults());
        assertEquals(config.hashCode(), VoidAuthRuntimeConfig.defaults().hashCode());
        assertThrows(IllegalArgumentException.class,
                () -> new VoidAuthRuntimeConfig(1, "NONE", 3, 300, 30, 5, true));
        assertThrows(IllegalArgumentException.class,
                () -> new VoidAuthRuntimeConfig(45, "  ", 3, 300, 30, 5, true));
    }

    @Test void parsesAutoLoginOfflineTrueFalseMissingAndInvalid() throws Exception {
        assertTrue(VoidAuthRuntimeConfig.load(write(
                "authentication:\n  auto-login-offline: true\n")).autoLoginOffline());
        assertFalse(VoidAuthRuntimeConfig.load(write(
                "authentication:\n  auto-login-offline: false\n")).autoLoginOffline());
        // missing key keeps offline auto-login enabled (the shipped default)
        assertTrue(VoidAuthRuntimeConfig.load(write("language: pt-BR\n")).autoLoginOffline());
        // a non-boolean value is rejected like every other authentication key
        assertThrows(IOException.class, () -> VoidAuthRuntimeConfig.load(write(
                "authentication:\n  auto-login-offline: banana\n")));
        assertEquals(VoidAuthRuntimeConfig.DEFAULT_AUTO_LOGIN_OFFLINE,
                VoidAuthRuntimeConfig.defaults().autoLoginOffline());
    }

    private Path write(String yaml) throws IOException {
        Path config = directory.resolve("config.yml");
        Files.writeString(config, yaml);
        return config;
    }
}
