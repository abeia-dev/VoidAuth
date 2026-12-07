package dev.voidauth.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Clock;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Persisted owner authorization for automatic updates.
 *
 * <p>The file {@code update-authorized.txt} inside the plugin/mod data folder records when the
 * owner ran {@code /voidauth update authorize} and for which target version. Automatic
 * downloading/staging ({@code atualizacao.modo: BAIXAR}) only happens while this file exists and
 * parses; without it the plugin only logs the console notice. A corrupted file is treated as
 * "not authorized" (fail-safe).</p>
 */
public final class VoidAuthUpdateAuthorization {

    public static final String FILE_NAME = "update-authorized.txt";

    /** A recorded authorization. */
    public record Grant(Instant authorizedAt, String targetVersion) {
        public Grant {
            Objects.requireNonNull(authorizedAt, "authorizedAt");
            Objects.requireNonNull(targetVersion, "targetVersion");
        }
    }

    private VoidAuthUpdateAuthorization() { }

    /** Reads the authorization file; empty when missing or corrupted. */
    public static Optional<Grant> load(Path dataFolder) {
        Objects.requireNonNull(dataFolder, "dataFolder");
        Path file = dataFolder.resolve(FILE_NAME);
        if (!Files.isRegularFile(file)) return Optional.empty();
        try {
            List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            Instant at = null;
            String version = null;
            for (String line : lines) {
                String trimmed = line.trim();
                if (trimmed.startsWith("authorized-at=")) {
                    try {
                        at = Instant.parse(trimmed.substring("authorized-at=".length()).trim());
                    } catch (DateTimeParseException ex) {
                        return Optional.empty(); // corrupted -> not authorized
                    }
                } else if (trimmed.startsWith("target-version=")) {
                    version = trimmed.substring("target-version=".length()).trim();
                }
            }
            if (at == null || version == null || version.isBlank()) return Optional.empty();
            return Optional.<Grant>of(new Grant(at, version));
        } catch (IOException | RuntimeException ex) {
            return Optional.empty();
        }
    }

    /** True when a valid authorization exists. */
    public static boolean isAuthorized(Path dataFolder) {
        return load(dataFolder).isPresent();
    }

    /** Records (or overwrites) the authorization for the given target version. */
    public static Grant grant(Path dataFolder, String targetVersion, Clock clock) throws IOException {
        Objects.requireNonNull(dataFolder, "dataFolder");
        Objects.requireNonNull(targetVersion, "targetVersion");
        Grant grant = new Grant(clock.instant(), targetVersion);
        Files.createDirectories(dataFolder);
        Path file = dataFolder.resolve(FILE_NAME);
        Path tmp = dataFolder.resolve(FILE_NAME + ".tmp");
        Files.write(tmp, List.of(
                "authorized-at=" + grant.authorizedAt(),
                "target-version=" + grant.targetVersion()), StandardCharsets.UTF_8);
        try {
            Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (java.nio.file.AtomicMoveNotSupportedException ex) {
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
        }
        return grant;
    }

    /** Removes the authorization; returns true when a file was actually removed. */
    public static boolean revoke(Path dataFolder) throws IOException {
        Objects.requireNonNull(dataFolder, "dataFolder");
        return Files.deleteIfExists(dataFolder.resolve(FILE_NAME));
    }
}
