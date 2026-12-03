package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthUpdateApplierTest {
    @TempDir Path directory;

    private static final Clock FIXED = Clock.fixed(Instant.parse("2026-12-03T12:00:00Z"), ZoneOffset.UTC);

    private Path jar(String name, String content) throws Exception {
        Path file = directory.resolve(name);
        Files.writeString(file, content);
        return file;
    }

    @Test void canStageRequiresGrantAndFile() throws Exception {
        Path jar = jar("VoidAuth-0.1.2.jar", "new");
        assertFalse(VoidAuthUpdateApplier.canStage(Optional.empty(), jar));
        var grant = VoidAuthUpdateAuthorization.grant(directory, "0.1.2", FIXED);
        assertFalse(VoidAuthUpdateApplier.canStage(Optional.of(grant), directory.resolve("missing.jar")));
        assertTrue(VoidAuthUpdateApplier.canStage(Optional.of(grant), jar));
    }

    @Test void stageTargetLivesInSiblingUpdateFolder() throws Exception {
        Path current = directory.resolve("plugins").resolve("VoidAuth-0.1.1.jar");
        assertEquals(directory.resolve("plugins").resolve("update").resolve("VoidAuth-0.1.1.jar"),
                VoidAuthUpdateApplier.stageTarget(current));
    }

    @Test void stageCopiesIntoUpdateFolderAndRemovesSidecar() throws Exception {
        Path plugins = directory.resolve("plugins");
        Files.createDirectories(plugins);
        Path current = plugins.resolve("VoidAuth-0.1.1.jar");
        Files.writeString(current, "old-jar");
        Path downloaded = plugins.resolve("VoidAuth-0.1.2.jar");
        Files.writeString(downloaded, "new-jar");
        Path staged = VoidAuthUpdateApplier.stage(downloaded, current);
        assertEquals(plugins.resolve("update").resolve("VoidAuth-0.1.1.jar"), staged);
        assertEquals("new-jar", Files.readString(staged));
        assertEquals("old-jar", Files.readString(current)); // jar in use untouched
        assertFalse(Files.exists(downloaded)); // sidecar removed
    }

    @Test void stageRefusesToOverwriteExistingStaging() throws Exception {
        Path plugins = directory.resolve("plugins");
        Files.createDirectories(plugins.resolve("update"));
        Path current = plugins.resolve("VoidAuth-0.1.1.jar");
        Files.writeString(current, "old-jar");
        Files.writeString(plugins.resolve("update").resolve("VoidAuth-0.1.1.jar"), "previous");
        Path downloaded = plugins.resolve("VoidAuth-0.1.2.jar");
        Files.writeString(downloaded, "new-jar");
        assertThrows(java.io.IOException.class, () -> VoidAuthUpdateApplier.stage(downloaded, current));
        assertEquals("previous", Files.readString(plugins.resolve("update").resolve("VoidAuth-0.1.1.jar")));
        assertTrue(Files.exists(downloaded)); // sidecar kept on failure
    }

    @Test void stageRefusesTheJarInUse() throws Exception {
        Path current = jar("VoidAuth-0.1.1.jar", "old-jar");
        assertThrows(java.io.IOException.class, () -> VoidAuthUpdateApplier.stage(current, current));
    }

    @Test void instructionsAlwaysDemandRestartAndNeverTouchRunningJar() throws Exception {
        Path plugins = directory.resolve("plugins");
        Path current = plugins.resolve("VoidAuth-0.1.1.jar");
        Path staged = VoidAuthUpdateApplier.stageTarget(current);
        var lines = VoidAuthUpdateApplier.instructions(staged, current);
        assertFalse(lines.isEmpty());
        assertTrue(lines.stream().anyMatch(l -> l.contains("Restart the server")));
        assertTrue(lines.stream().anyMatch(l -> l.contains("was not modified")));
    }
}
