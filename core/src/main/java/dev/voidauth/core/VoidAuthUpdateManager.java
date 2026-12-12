package dev.voidauth.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.NonNull;

/**
 * Coordinates update checks, downloads, owner authorization and staging for one module
 * (Bukkit, Fabric or Velocity). This is the state machine behind the {@code /voidauth update}
 * command on Paper and behind the periodic background checks on every module.
 *
 * <p>Policy (fail-safe everywhere):</p>
 * <ul>
 *   <li>A newer release always produces a console notice on every server start.</li>
 *   <li>{@code modo: BAIXAR} downloads/stages automatically <em>only</em> while a valid
 *       {@code update-authorized.txt} exists; otherwise it only notices.</li>
 *   <li>{@code modo: ATUALIZAR} downloads/verifies/stages automatically on every check with
 *       <em>no</em> authorization, and exposes the staged release once via
 *       {@link #consumeStagedUpdate()} so the platform layer can restart the server
 *       (Paper does; Fabric/Velocity only log, because they have no update-folder staging).</li>
 *   <li>Manual command actions ({@code download}, {@code authorize}, {@code revoke},
 *       {@code apply}) are explicit admin actions and report their outcome as text.</li>
 *   <li>The jar in use is never overwritten, executed or deleted; applying always requires a
 *       restart.</li>
 *   <li>Any error becomes a failed {@link CommandResult} or a logged skip — never an exception
 *       that could reach the login flow. In {@code ATUALIZAR} mode a failed download/verify/
 *       staging never restarts the server: it keeps running the current version (fail-safe).</li>
 * </ul>
 */
public final class VoidAuthUpdateManager {

    /** Outcome of a command-style action, meant to be shown to an admin. */
    public record CommandResult(boolean success, List<@NonNull String> lines) {
        public CommandResult {
            Objects.requireNonNull(lines, "lines");
            lines = List.copyOf(lines);
        }
    }

    private final VoidAuthUpdateChecker checker;
    private final VoidAuthUpdateConfig.Holder config;
    private final Path dataFolder;
    private final Path targetFolder;
    private final Path currentJar; // nullable: null means "no update-folder staging" (Fabric/Velocity)
    private final VoidAuthUpdateChecker.Module module;
    private final String currentVersion;
    private final System.Logger logger;
    private final Clock clock;
    private final VoidAuthMessageResolver console;
    private volatile Path lastDownloaded;
    private volatile VoidAuthUpdateChecker.UpdateInfo stagedUpdate;

    public VoidAuthUpdateManager(VoidAuthUpdateChecker checker, VoidAuthUpdateConfig.Holder config,
            Path dataFolder, Path targetFolder, Path currentJar, VoidAuthUpdateChecker.Module module,
            String currentVersion, System.Logger logger, Clock clock) {
        this(checker, config, dataFolder, targetFolder, currentJar, module, currentVersion, logger, clock,
                VoidAuthMessageResolver.englishOnly());
    }

    /**
     * @param console resolves the translated console lines and command-result lines; never null.
     *                Fail-safe: when the language bundle cannot provide a key the English text is used.
     */
    public VoidAuthUpdateManager(VoidAuthUpdateChecker checker, VoidAuthUpdateConfig.Holder config,
            Path dataFolder, Path targetFolder, Path currentJar, VoidAuthUpdateChecker.Module module,
            String currentVersion, System.Logger logger, Clock clock, VoidAuthMessageResolver console) {
        this.checker = Objects.requireNonNull(checker, "checker");
        this.config = Objects.requireNonNull(config, "config");
        this.dataFolder = Objects.requireNonNull(dataFolder, "dataFolder");
        this.targetFolder = Objects.requireNonNull(targetFolder, "targetFolder");
        this.currentJar = currentJar;
        this.module = Objects.requireNonNull(module, "module");
        this.currentVersion = Objects.requireNonNull(currentVersion, "currentVersion");
        this.logger = Objects.requireNonNull(logger, "logger");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.console = Objects.requireNonNull(console, "console");
    }

    public String currentVersion() {
        return currentVersion;
    }

    public Optional<VoidAuthUpdateChecker.UpdateInfo> lastUpdate() {
        return Optional.ofNullable(lastUpdateInfo);
    }

    private volatile VoidAuthUpdateChecker.UpdateInfo lastUpdateInfo;

    /** A check honouring {@code atualizacao.habilitado}; {@code force} bypasses the TTL cache. */
    public VoidAuthUpdateChecker.CheckResult check(boolean force) {
        VoidAuthUpdateConfig cfg = config.current();
        if (!cfg.enabled()) {
            return VoidAuthUpdateChecker.CheckResult.failed(console.resolve(
                    "console.update.disabled-detail",
                    "update checks are disabled (atualizacao.habilitado=false)"));
        }
        VoidAuthUpdateChecker.CheckResult result = force
                ? checker.checkNow(currentVersion, module)
                : checker.check(currentVersion, module);
        if (result.updateAvailable()) lastUpdateInfo = result.info();
        return result;
    }

    /**
     * Periodic/startup check. Always logs a console notice when an update exists (every start,
     * because the checker cache is in-memory only). With {@code modo: BAIXAR} and a recorded
     * authorization it also downloads and stages the new jar. With {@code modo: ATUALIZAR} it
     * downloads/verifies/stages with no authorization at all and marks the release as staged
     * (see {@link #consumeStagedUpdate()}).
     */
    public void runPeriodicCheck() {
        // A previous signal is not proof that the staged bytes still match this release.
        stagedUpdate = null;
        VoidAuthUpdateChecker.CheckResult result = check(false);
        switch (result.status()) {
            case UPDATE_AVAILABLE -> {
                VoidAuthUpdateChecker.UpdateInfo info = result.info();
                logger.log(System.Logger.Level.WARNING, console.resolve("console.update.available",
                        java.util.Map.of("version", info.version(), "url", info.releaseUrl(),
                                "current", currentVersion),
                        "Latest version is {version} (you are on {current}): {url}"));
                switch (config.current().mode()) {
                    case ATUALIZAR -> autoDownloadAndStage(info, true);
                    case BAIXAR -> {
                        if (VoidAuthUpdateAuthorization.isAuthorized(dataFolder)) {
                            autoDownloadAndStage(info, false);
                        } else {
                            logger.log(System.Logger.Level.INFO, console.resolve(
                                    "console.update.download-skipped",
                                    "Automatic download skipped: not authorized. Run '/voidauth update"
                                            + " authorize' (Paper) to allow automatic updates; until then"
                                            + " only this notice is shown."));
                        }
                    }
                    case AVISAR -> { /* notice only, never downloads */ }
                }
            }
            case UP_TO_DATE -> logger.log(System.Logger.Level.INFO, console.resolve(
                    "console.update.up-to-date",
                    java.util.Map.of("version", currentVersion),
                    "VoidAuth is up to date ({version})."));
            case CHECK_FAILED -> logger.log(System.Logger.Level.INFO, console.resolve(
                    "console.update.check-skipped",
                    java.util.Map.of("detail", result.detail()),
                    "Update check skipped: {detail}"));
            default -> { }
        }
    }

    /**
     * Consume-once view of the update that {@code modo: ATUALIZAR} just staged: returns the
     * staged release exactly once and clears the flag, so the platform layer can react a single
     * time (Paper restarts the server; platforms without update-folder staging only log).
     * Empty in every other mode and whenever download/verify/staging failed.
     */
    public Optional<VoidAuthUpdateChecker.UpdateInfo> consumeStagedUpdate() {
        VoidAuthUpdateChecker.UpdateInfo info = stagedUpdate;
        stagedUpdate = null;
        return Optional.ofNullable(info);
    }

    private void autoDownloadAndStage(VoidAuthUpdateChecker.UpdateInfo info, boolean restartPending) {
        try {
            if (currentJar != null) {
                Path staged = VoidAuthUpdateApplier.stageTarget(currentJar);
                if (Files.exists(staged)) {
                    VoidAuthUpdateIntegrity.verify(staged, info);
                    if (restartPending) stagedUpdate = info;
                    logger.log(System.Logger.Level.WARNING, console.resolve("console.update.already-staged",
                            java.util.Map.of("version", info.version(), "path", staged.toString()),
                            "Update {version} is already staged at {path}; restart the server to apply."
                                    + " The jar in use was not modified."));
                    return;
                }
            }
            Path jar = targetFolder.resolve(module.assetName(info.version()));
            if (!Files.exists(jar)) jar = checker.download(info, targetFolder);
            VoidAuthUpdateIntegrity.verify(jar, info);
            lastDownloaded = jar;
            if (currentJar != null) {
                try {
                    Path staged = VoidAuthUpdateApplier.stage(jar, currentJar);
                    lastDownloaded = null;
                    logger.log(System.Logger.Level.WARNING, console.resolve("console.update.staged",
                            java.util.Map.of("version", info.version(), "path", staged.toString()),
                            "Update {version} staged at {path}; restart the server to apply."
                                    + " The jar in use was not modified."));
                    if (restartPending) stagedUpdate = info;
                } catch (IOException ex) {
                    logger.log(System.Logger.Level.INFO, console.resolve("console.update.stage-failed",
                            java.util.Map.of("error", String.valueOf(ex.getMessage()), "path", jar.toString()),
                            "Could not stage the update automatically: {error}"
                                    + " (verified jar kept at {path})."));
                }
            } else {
                logger.log(System.Logger.Level.WARNING, console.resolve("console.update.downloaded-no-stage",
                        java.util.Map.of("path", jar.toString(),
                                "asset", module.assetName(currentVersion),
                                "folder", targetFolder.toString()),
                        "Jar downloaded to {path}; restart the server to apply and remove the old {asset}"
                                + " from {folder}."));
            }
        } catch (Exception ex) {
            logger.log(System.Logger.Level.WARNING, console.resolve("console.update.download-failed",
                    java.util.Map.of("error", String.valueOf(ex.getMessage()), "version", currentVersion),
                    "Automatic update download failed: {error}"
                            + " (the server keeps running version {version})."));
        }
    }

    /** {@code /voidauth update} — force a check and report installed vs available version. */
    public CommandResult status() {
        VoidAuthUpdateChecker.CheckResult result = check(true);
        List<@NonNull String> lines = new ArrayList<>();
        lines.add(console.resolve("console.update.status-installed",
                java.util.Map.of("version", currentVersion),
                "Installed version: {version}"));
        switch (result.status()) {
            case UPDATE_AVAILABLE -> {
                lines.add(console.resolve("console.update.status-available",
                        java.util.Map.of("version", result.info().version(), "url", result.info().releaseUrl(),
                                "current", currentVersion),
                        "Latest version is {version} (you are on {current}) ({url})"));
                return new CommandResult(true, lines);
            }
            case UP_TO_DATE -> {
                lines.add(console.resolve("console.update.status-up-to-date",
                        "VoidAuth is up to date."));
                return new CommandResult(true, lines);
            }
            default -> {
                lines.add(console.resolve("console.update.status-failed",
                        java.util.Map.of("detail", result.detail(), "version", currentVersion),
                        "Update check failed: {detail} (running {version})"));
                return new CommandResult(false, lines);
            }
        }
    }

    /** {@code /voidauth update download} — download the new jar now, verifying sha256 + size. */
    public CommandResult download() {
        VoidAuthUpdateChecker.CheckResult result = check(true);
        if (!result.updateAvailable()) {
            return new CommandResult(false, List.of(console.resolve("console.update.download-none",
                    java.util.Map.of("status", result.status().name(), "detail", result.detail()),
                    "No update available to download ({status}: {detail}).")));
        }
        try {
            Path jar = checker.download(result.info(), targetFolder);
            lastDownloaded = jar;
            lastUpdateInfo = result.info();
            return new CommandResult(true, List.of(
                    console.resolve("console.update.downloaded",
                            java.util.Map.of("asset", result.info().assetName(), "path", jar.toString()),
                            "Downloaded {asset} to {path} (sha256 verified)."),
                    console.resolve("console.update.download-restart",
                            "Restart the server to apply; the jar in use was not modified."),
                    console.resolve("console.update.download-apply-hint",
                            "Run '/voidauth update apply' to stage it into the update folder"
                                    + " for the next restart.")));
        } catch (Exception ex) {
            return new CommandResult(false, List.of(console.resolve("console.update.download-refused",
                    java.util.Map.of("error", String.valueOf(ex.getMessage())),
                    "Download refused: {error}")));
        }
    }

    /** {@code /voidauth update authorize} — persist owner authorization for the available version. */
    public CommandResult authorize() {
        VoidAuthUpdateChecker.CheckResult result = check(true);
        if (!result.updateAvailable()) {
            return new CommandResult(false, List.of(console.resolve("console.update.authorize-none",
                    java.util.Map.of("status", result.status().name(), "detail", result.detail()),
                    "No update available; nothing to authorize ({status}: {detail}).")));
        }
        try {
            VoidAuthUpdateAuthorization.Grant grant =
                    VoidAuthUpdateAuthorization.grant(dataFolder, result.info().version(), clock);
            return new CommandResult(true, List.of(
                    console.resolve("console.update.authorized",
                            java.util.Map.of("version", grant.targetVersion(),
                                    "file", VoidAuthUpdateAuthorization.FILE_NAME,
                                    "time", String.valueOf(grant.authorizedAt())),
                            "Automatic updates authorized for VoidAuth {version} (recorded in {file}"
                                    + " at {time})."),
                    console.resolve("console.update.authorized-hint",
                            "With atualizacao.modo=BAIXAR the plugin will now download/stage updates"
                                    + " automatically on restart checks.")));
        } catch (IOException ex) {
            return new CommandResult(false, List.of(console.resolve("console.update.authorize-failed",
                    java.util.Map.of("error", String.valueOf(ex.getMessage())),
                    "Could not record the authorization: {error}")));
        }
    }

    /** {@code /voidauth update revoke} — remove the persisted authorization. */
    public CommandResult revoke() {
        try {
            boolean removed = VoidAuthUpdateAuthorization.revoke(dataFolder);
            return new CommandResult(true, List.of(console.resolve(removed
                    ? "console.update.revoked" : "console.update.revoke-none",
                    removed
                            ? "Update authorization removed; only console notices remain."
                            : "No update authorization was present.")));
        } catch (IOException ex) {
            return new CommandResult(false, List.of(console.resolve("console.update.revoke-failed",
                    java.util.Map.of("error", String.valueOf(ex.getMessage())),
                    "Could not remove the authorization: {error}")));
        }
    }

    /**
     * {@code /voidauth update apply} — only with a recorded authorization and a downloaded,
     * verified jar: stage it for the next restart (Paper {@code update/} folder) or, when no
     * running-jar path is known (Fabric/Velocity), print the manual restart instructions.
     * Never overwrites the jar in use and never restarts the server.
     */
    public CommandResult apply() {
        Optional<VoidAuthUpdateAuthorization.Grant> grant = VoidAuthUpdateAuthorization.load(dataFolder);
        if (grant.isEmpty()) {
            return new CommandResult(false, List.of(console.resolve("console.update.apply-not-authorized",
                    "Not authorized: run '/voidauth update authorize' first.")));
        }
        Path jar = findDownloaded(grant.get());
        if (jar == null) {
            return new CommandResult(false, List.of(console.resolve("console.update.apply-nothing-downloaded",
                    "Nothing downloaded yet: run '/voidauth update download' first.")));
        }
        try {
            VoidAuthUpdateChecker.CheckResult result = check(true);
            if (!result.updateAvailable() || !grant.get().targetVersion().equals(result.info().version())) {
                throw new IOException("Cannot verify the authorized version against the current release");
            }
            VoidAuthUpdateIntegrity.verify(jar, result.info());
        } catch (IOException ex) {
            return new CommandResult(false, List.of(console.resolve("console.update.apply-failed",
                    java.util.Map.of("error", String.valueOf(ex.getMessage()), "path", jar.toString()),
                    "Could not stage the update: {error} (verified jar kept at {path}).")));
        }
        if (currentJar == null) {
            return new CommandResult(true, List.of(
                    console.resolve("console.update.apply-manual-ready",
                            java.util.Map.of("path", jar.toString()),
                            "Verified jar ready at {path}."),
                    console.resolve("console.update.apply-manual-steps",
                            java.util.Map.of("asset", module.assetName(currentVersion),
                                    "folder", targetFolder.toString()),
                            "Stop the server, remove the old {asset} from {folder},"
                                    + " and restart with the new jar in place.")));
        }
        try {
            Path staged = VoidAuthUpdateApplier.stage(jar, currentJar);
            lastDownloaded = null;
            List<String> lines = new ArrayList<>();
            lines.add(console.resolve("console.update.staged-line",
                    java.util.Map.of("file", jar.getFileName().toString(), "path", staged.toString()),
                    "Staged {file} as {path} (sha256 was verified at download)."));
            lines.addAll(VoidAuthUpdateApplier.instructions(staged, currentJar, console));
            return new CommandResult(true, lines);
        } catch (IOException ex) {
            return new CommandResult(false, List.of(console.resolve("console.update.apply-failed",
                    java.util.Map.of("error", String.valueOf(ex.getMessage()), "path", jar.toString()),
                    "Could not stage the update: {error} (verified jar kept at {path}).")));
        }
    }

    private Path findDownloaded(VoidAuthUpdateAuthorization.Grant grant) {
        Path candidate = targetFolder.resolve(module.assetName(grant.targetVersion()));
        // Prefer the jar this session actually downloaded and verified; fall back to the
        // well-known asset name so a restart (where lastDownloaded is empty) still works.
        Path downloaded = lastDownloaded;
        if (downloaded != null && downloaded.equals(candidate) && Files.isRegularFile(downloaded)) {
            return downloaded;
        }
        return Files.isRegularFile(candidate) ? candidate : null;
    }
}
