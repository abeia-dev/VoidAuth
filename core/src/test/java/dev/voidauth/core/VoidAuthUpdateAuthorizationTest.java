package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthUpdateAuthorizationTest {
    @TempDir Path directory;

    private static final Clock FIXED = Clock.fixed(Instant.parse("2026-12-03T12:00:00Z"), ZoneOffset.UTC);

    @Test void missingFileMeansNotAuthorized() {
        assertTrue(VoidAuthUpdateAuthorization.load(directory).isEmpty());
        assertFalse(VoidAuthUpdateAuthorization.isAuthorized(directory));
    }

    @Test void grantPersistsVersionAndTimestamp() throws Exception {
        var grant = VoidAuthUpdateAuthorization.grant(directory, "0.1.2", FIXED);
        assertEquals(Instant.parse("2026-12-03T12:00:00Z"), grant.authorizedAt());
        assertEquals("0.1.2", grant.targetVersion());
        assertTrue(Files.isRegularFile(directory.resolve(VoidAuthUpdateAuthorization.FILE_NAME)));
        var loaded = VoidAuthUpdateAuthorization.load(directory);
        assertTrue(loaded.isPresent());
        assertEquals("0.1.2", loaded.get().targetVersion());
        assertEquals(grant.authorizedAt(), loaded.get().authorizedAt());
        assertTrue(VoidAuthUpdateAuthorization.isAuthorized(directory));
    }

    @Test void grantOverwritesPreviousVersion() throws Exception {
        VoidAuthUpdateAuthorization.grant(directory, "0.1.2", FIXED);
        VoidAuthUpdateAuthorization.grant(directory, "0.1.3", FIXED);
        assertEquals("0.1.3", VoidAuthUpdateAuthorization.load(directory).orElseThrow().targetVersion());
    }

    @Test void revokeRemovesTheFile() throws Exception {
        VoidAuthUpdateAuthorization.grant(directory, "0.1.2", FIXED);
        assertTrue(VoidAuthUpdateAuthorization.revoke(directory));
        assertTrue(VoidAuthUpdateAuthorization.load(directory).isEmpty());
        assertFalse(VoidAuthUpdateAuthorization.revoke(directory));
    }

    @Test void corruptedFileMeansNotAuthorized() throws Exception {
        Files.writeString(directory.resolve(VoidAuthUpdateAuthorization.FILE_NAME),
                "authorized-at=not-a-date\ntarget-version=0.1.2\n");
        assertTrue(VoidAuthUpdateAuthorization.load(directory).isEmpty());
        Files.writeString(directory.resolve(VoidAuthUpdateAuthorization.FILE_NAME),
                "authorized-at=2026-12-03T12:00:00Z\n"); // missing target-version
        assertTrue(VoidAuthUpdateAuthorization.load(directory).isEmpty());
        Files.writeString(directory.resolve(VoidAuthUpdateAuthorization.FILE_NAME), "garbage");
        assertTrue(VoidAuthUpdateAuthorization.load(directory).isEmpty());
    }
}
