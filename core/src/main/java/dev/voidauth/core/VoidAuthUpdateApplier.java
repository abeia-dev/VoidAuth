package dev.voidauth.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Staging policy for applying a downloaded update on the next restart.
 *
 * <p>The jar that is currently loaded is never overwritten, moved or deleted at runtime. On
 * Paper-style servers the verified jar is copied into the sibling {@code update/} folder under
 * the <em>current</em> jar's file name, which the server applies automatically on the next
 * start; the downloaded sidecar file (different name, not in use) is then removed. Every
 * application requires a restart; the plugin never restarts the server by itself.</p>
 */
public final class VoidAuthUpdateApplier {

    /** Paper/Bukkit convention: jars in {@code plugins/update/} replace same-named jars at startup. */
    public static final String UPDATE_FOLDER = "update";

    private VoidAuthUpdateApplier() { }

    /** Staging is allowed only with an owner authorization and an existing downloaded jar. */
    public static boolean canStage(Optional<VoidAuthUpdateAuthorization.Grant> grant, Path downloadedJar) {
        return grant.isPresent() && downloadedJar != null && Files.isRegularFile(downloadedJar);
    }

    /** Staging target for a running jar: {@code <plugins>/update/<current jar file name>}. */
    public static Path stageTarget(Path currentJar) {
        Objects.requireNonNull(currentJar, "currentJar");
        Path parent = currentJar.getParent();
        Path update = parent == null ? Path.of(UPDATE_FOLDER) : parent.resolve(UPDATE_FOLDER);
        return update.resolve(currentJar.getFileName().toString());
    }

    /**
     * Copies the verified {@code downloadedJar} into {@code update/<current jar name>} and removes
     * the downloaded sidecar. Never touches {@code currentJar} itself.
     *
     * @throws IOException when the update was already staged or the inputs are unsafe
     */
    public static Path stage(Path downloadedJar, Path currentJar) throws IOException {
        Objects.requireNonNull(downloadedJar, "downloadedJar");
        Objects.requireNonNull(currentJar, "currentJar");
        if (downloadedJar.equals(currentJar)
                || downloadedJar.getFileName().toString().equals(currentJar.getFileName().toString())) {
            throw new IOException("refusing to stage over the jar that is currently in use");
        }
        if (!Files.isRegularFile(downloadedJar)) {
            throw new IOException("downloaded jar not found: " + downloadedJar);
        }
        Path target = stageTarget(currentJar);
        Files.createDirectories(target.getParent());
        if (Files.exists(target)) {
            throw new IOException("already staged for the next restart: " + target);
        }
        Files.copy(downloadedJar, target, StandardCopyOption.COPY_ATTRIBUTES);
        Files.deleteIfExists(downloadedJar);
        return target;
    }

    /** Human-readable restart instructions for a staged update (English fallback text). */
    public static List<String> instructions(Path stagedTarget, Path currentJar) {
        return instructions(stagedTarget, currentJar, VoidAuthMessageResolver.englishOnly());
    }

    /** Human-readable restart instructions, translated through {@code console}. */
    public static List<String> instructions(Path stagedTarget, Path currentJar, VoidAuthMessageResolver console) {
        Objects.requireNonNull(console, "console");
        return List.of(
                console.resolve("console.update.instruction-restart",
                        "Restart the server to apply the update; the jar in use was not modified."),
                console.resolve("console.update.instruction-replaces",
                        java.util.Map.of("current", currentJar.getFileName().toString(),
                                "staged", stagedTarget.toString()),
                        "At startup the server replaces {current} with {staged}."),
                console.resolve("console.update.instruction-manual",
                        java.util.Map.of("staged", stagedTarget.toString(), "current", currentJar.toString()),
                        "If your server does not apply the update folder automatically, stop the server and"
                                + " copy {staged} over {current} manually."));
    }
}
