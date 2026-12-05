package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthUpdateConfigTest {
    @TempDir Path directory;

    private Path write(String content) throws Exception {
        Path file = directory.resolve("config.yml");
        Files.writeString(file, content);
        return file;
    }

    @Test void defaultsMatchShippedConfig() {
        VoidAuthUpdateConfig config = VoidAuthUpdateConfig.defaults();
        assertTrue(config.enabled());
        assertEquals(VoidAuthUpdateConfig.Mode.AVISAR, config.mode());
        assertEquals(360, config.intervalMinutes());
        assertEquals(Duration.ofMinutes(360), config.interval());
    }

    @Test void missingFileYieldsDefaults() {
        assertEquals(VoidAuthUpdateConfig.defaults(),
                VoidAuthUpdateConfig.load(directory.resolve("nope.yml")));
    }

    @Test void loadsCustomValues() throws Exception {
        var config = VoidAuthUpdateConfig.load(write("""
                atualizacao:
                  habilitado: false
                  modo: BAIXAR
                  intervalo-minutos: 60
                """));
        assertFalse(config.enabled());
        assertEquals(VoidAuthUpdateConfig.Mode.BAIXAR, config.mode());
        assertEquals(60, config.intervalMinutes());
    }

    @Test void invalidValuesFallBackToSafeDefaults() throws Exception {
        var config = VoidAuthUpdateConfig.load(write("""
                atualizacao:
                  habilitado: "yes"
                  modo: SUPERUSER
                  intervalo-minutos: not-a-number
                """));
        assertEquals(VoidAuthUpdateConfig.defaults(), config);
    }

    @Test void intervalIsClampedToMinimumAndMaximum() throws Exception {
        assertEquals(VoidAuthUpdateConfig.MIN_INTERVAL_MINUTES,
                VoidAuthUpdateConfig.load(write("atualizacao:\n  intervalo-minutos: 5\n")).intervalMinutes());
        assertEquals(VoidAuthUpdateConfig.MAX_INTERVAL_MINUTES,
                VoidAuthUpdateConfig.load(write("atualizacao:\n  intervalo-minutos: 999999\n")).intervalMinutes());
    }

    @Test void nonMappingSectionYieldsDefaults() throws Exception {
        assertEquals(VoidAuthUpdateConfig.defaults(),
                VoidAuthUpdateConfig.load(write("atualizacao: 42\n")));
    }

    @Test void brokenYamlYieldsDefaults() throws Exception {
        assertEquals(VoidAuthUpdateConfig.defaults(),
                VoidAuthUpdateConfig.load(write("atualizacao:\n  habilitado: [unclosed\n")));
    }

    @Test void modeParsingIsLenient() {
        assertEquals(VoidAuthUpdateConfig.Mode.BAIXAR, VoidAuthUpdateConfig.Mode.parse("baixar"));
        assertEquals(VoidAuthUpdateConfig.Mode.BAIXAR, VoidAuthUpdateConfig.Mode.parse(" BAIXAR "));
        assertEquals(VoidAuthUpdateConfig.Mode.AVISAR, VoidAuthUpdateConfig.Mode.parse("avisar"));
        assertEquals(VoidAuthUpdateConfig.Mode.AVISAR, VoidAuthUpdateConfig.Mode.parse("anything-else"));
        assertEquals(VoidAuthUpdateConfig.Mode.AVISAR, VoidAuthUpdateConfig.Mode.parse(null));
    }

    @Test void atualizarModeParsesNameAndAliases() {
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse("ATUALIZAR"));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse("atualizar"));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse("  Atualizar "));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse("SEMPRE"));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse("sempre"));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse("AUTO"));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse("auto"));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse("ALWAYS"));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse(" always "));
        // unknown values still fall back to AVISAR, never to ATUALIZAR
        assertEquals(VoidAuthUpdateConfig.Mode.AVISAR, VoidAuthUpdateConfig.Mode.parse("ATUALIZA"));
        assertEquals(VoidAuthUpdateConfig.Mode.AVISAR, VoidAuthUpdateConfig.Mode.parse(""));
        assertEquals(VoidAuthUpdateConfig.Mode.AVISAR, VoidAuthUpdateConfig.Mode.parse("   "));
    }

    @Test void defaultModeStaysAvisar() {
        assertEquals(VoidAuthUpdateConfig.Mode.AVISAR, VoidAuthUpdateConfig.DEFAULT_MODE);
        assertEquals(VoidAuthUpdateConfig.Mode.AVISAR, VoidAuthUpdateConfig.defaults().mode());
    }

    @Test void loadsAtualizarModeFromConfigFile() throws Exception {
        var config = VoidAuthUpdateConfig.load(write("atualizacao:\n  modo: ATUALIZAR\n"));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, config.mode());
        var alias = VoidAuthUpdateConfig.load(write("atualizacao:\n  modo: sempre\n"));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, alias.mode());
    }

    @Test void atualizarModeParsesWithAliases() {
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse("atualizar"));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse(" ATUALIZAR "));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse("sempre"));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse("auto"));
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse("always"));
        // the default stays AVISAR: missing or invalid values never enable unattended updates
        assertNotEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR,
                VoidAuthUpdateConfig.Mode.parse("anything-else"));
        assertNotEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, VoidAuthUpdateConfig.Mode.parse(null));
    }

    @Test void loadsAtualizarModeFromFile() throws Exception {
        var config = VoidAuthUpdateConfig.load(write("""
                atualizacao:
                  habilitado: true
                  modo: ATUALIZAR
                  intervalo-minutos: 60
                """));
        assertTrue(config.enabled());
        assertEquals(VoidAuthUpdateConfig.Mode.ATUALIZAR, config.mode());
        assertEquals(60, config.intervalMinutes());
    }

    @Test void holderSwapsSnapshotsAndKeepsPreviousOnMissingFile() throws Exception {
        var holder = new VoidAuthUpdateConfig.Holder();
        assertEquals(VoidAuthUpdateConfig.defaults(), holder.current());
        holder.reload(write("atualizacao:\n  modo: BAIXAR\n"));
        assertEquals(VoidAuthUpdateConfig.Mode.BAIXAR, holder.current().mode());
        // missing file keeps the previous snapshot instead of resetting to defaults
        Files.delete(directory.resolve("config.yml"));
        holder.reload(directory.resolve("config.yml"));
        assertEquals(VoidAuthUpdateConfig.Mode.BAIXAR, holder.current().mode());
        holder.update(VoidAuthUpdateConfig.defaults());
        assertEquals(VoidAuthUpdateConfig.Mode.AVISAR, holder.current().mode());
    }
}
