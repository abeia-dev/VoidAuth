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
