package dev.voidauth.core;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

final class VoidAuthImpersonationSettingsTest {
    @TempDir Path directory;

    @Test void missingFileAndMissingSectionKeepTheDefaults() throws Exception {
        assertEquals(java.time.Duration.ofSeconds(60),
                VoidAuthImpersonationSettings.load(directory.resolve("absent.yml")).ticketTtl());

        Path config = directory.resolve("config.yml");
        Files.writeString(config, "language: pt-BR\nauthentication:\n  identity-mode: AUTO\n",
                StandardCharsets.UTF_8);
        assertEquals(VoidAuthImpersonationSettings.defaults(), VoidAuthImpersonationSettings.load(config));

        Files.writeString(config, "impersonacao:\n", StandardCharsets.UTF_8);
        assertEquals(VoidAuthImpersonationSettings.defaults(), VoidAuthImpersonationSettings.load(config));
    }

    @Test void loadsTheConfiguredTicketTtl() throws Exception {
        Path config = directory.resolve("config.yml");
        Files.writeString(config, "impersonacao:\n"
                + "  # Quanto tempo o administrador tem para reconectar.\n"
                + "  validade-segundos: 120\n", StandardCharsets.UTF_8);
        var settings = VoidAuthImpersonationSettings.load(config);
        assertEquals(120, settings.ticketTtlSeconds());
        assertEquals(java.time.Duration.ofSeconds(120), settings.ticketTtl());
    }

    @Test void rejectsInvalidTtlValues() throws Exception {
        Path config = directory.resolve("config.yml");
        Files.writeString(config, "impersonacao:\n  validade-segundos: 5\n", StandardCharsets.UTF_8);
        assertThrows(java.io.IOException.class, () -> VoidAuthImpersonationSettings.load(config));
        Files.writeString(config, "impersonacao:\n  validade-segundos: 4000\n", StandardCharsets.UTF_8);
        assertThrows(java.io.IOException.class, () -> VoidAuthImpersonationSettings.load(config));
        Files.writeString(config, "impersonacao:\n  validade-segundos: logo\n", StandardCharsets.UTF_8);
        assertThrows(java.io.IOException.class, () -> VoidAuthImpersonationSettings.load(config));
        Files.writeString(config, "impersonacao: 60\n", StandardCharsets.UTF_8);
        assertThrows(java.io.IOException.class, () -> VoidAuthImpersonationSettings.load(config));
    }

    @Test void recordRejectsOutOfRangeValues() {
        assertThrows(IllegalArgumentException.class,
                () -> new VoidAuthImpersonationSettings(VoidAuthImpersonationSettings.MIN_TICKET_TTL_SECONDS - 1));
        assertThrows(IllegalArgumentException.class,
                () -> new VoidAuthImpersonationSettings(VoidAuthImpersonationSettings.MAX_TICKET_TTL_SECONDS + 1));
        assertEquals(VoidAuthImpersonationSettings.DEFAULT_TICKET_TTL_SECONDS,
                VoidAuthImpersonationSettings.defaults().ticketTtlSeconds());
    }
}
