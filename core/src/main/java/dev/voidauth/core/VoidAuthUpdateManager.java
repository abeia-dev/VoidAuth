package dev.voidauth.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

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
    public record CommandResult(boolean success, List<String> lines) {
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
    private volatile Path lastDownloaded;
    private volatile VoidAuthUpdateChecker.UpdateInfo stagedUpdate;

    public VoidAuthUpdateManager(VoidAuthUpdateChecker checker, VoidAuthUpdateConfig.Holder config,
            Path dataFolder, Path targetFolder, Path currentJar, VoidAuthUpdateChecker.Module module,
            String currentVersion, System.Logger logger, Clock clock) {
        this.checker = Objects.requireNonNull(checker, "checker");
        this.config = Objects.requireNonNull(config, "config");
        this.dataFolder = Objects.requireNonNull(dataFolder, "dataFolder");
        this.targetFolder = Objects.requireNonNull(targetFolder, "targetFolder");
        this.currentJar = currentJar;
        this.module = Objects.requireNonNull(module, "module");
        this.currentVersion = Objects.requireNonNull(currentVersion, "currentVersion");
        this.logger = Objects.requireNonNull(logger, "logger");
        this.clock = Objects.requireNonNull(clock, "clock");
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
            return VoidAuthUpdateChecker.CheckResult.failed(
                    "update checks are disabled (atualizacao.habilitado=false)");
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
        VoidAuthUpdateChecker.CheckResult result = check(false);
        switch (result.status()) {
            case UPDATE_AVAILABLE -> {
                VoidAuthUpdateChecker.UpdateInfo info = result.info();
                logger.log(System.Logger.Level.WARNING, "[VoidAuth] Update available: " + info.version()
                        + " - " + info.releaseUrl());
                switch (config.current().mode()) {
                    case ATUALIZAR -> autoDownloadAndStage(info, true);
                    case BAIXAR -> {
                        if (VoidAuthUpdateAuthorization.isAuthorized(dataFolder)) {
                            autoDownloadAndStage(info, false);
                        } else {
                            logger.log(System.Logger.Level.INFO, "[VoidAuth] Automatic download skipped:"
                                    + " not authorized. Run '/voidauth update authorize' (Paper) to allow"
                                    + " automatic updates; until then only this notice is shown.");
                        }
                    }
                    case AVISAR -> { /* notice only, never downloads */ }
                }
            }
            case UP_TO_DATE -> logger.log(System.Logger.Level.INFO,
                    "[VoidAuth] VoidAuth is up to date (" + currentVersion + ").");
            case CHECK_FAILED -> logger.log(System.Logger.Level.INFO,
                    "[VoidAuth] Update check skipped: " + result.detail());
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
            Path jar = lastDownloaded;
            if (jar == null || !Files.isRegularFile(jar)) jar = checker.download(info, targetFolder);
            lastDownloaded = jar;
            if (currentJar != null) {
                try {
                    Path staged = VoidAuthUpdateApplier.stage(jar, currentJar);
                    lastDownloaded = null;
                    logger.log(System.Logger.Level.WARNING, "[VoidAuth] Update " + info.version()
                            + " staged at " + staged + "; restart the server to apply."
                            + " The jar in use was not modified.");
                    if (restartPending) stagedUpdate = info;
                } catch (IOException ex) {
                    Path target = VoidAuthUpdateApplier.stageTarget(currentJar);
                    if (restartPending && Files.isRegularFile(target)) {
                        // staged by an earlier check whose restart never happened: still pending
                        stagedUpdate = info;
                        logger.log(System.Logger.Level.WARNING, "[VoidAuth] Update " + info.version()
                                + " is already staged at " + target + "; restart the server to apply."
                                + " The jar in use was not modified.");
                    } else {
                        logger.log(System.Logger.Level.INFO, "[VoidAuth] Could not stage the update"
                                + " automatically: " + ex.getMessage() + " (verified jar kept at " + jar + ").");
                    }
                }
            } else {
                logger.log(System.Logger.Level.WARNING, "[VoidAuth] Jar downloaded to " + jar
                        + "; restart the server to apply and remove the old "
                        + module.assetName(currentVersion) + " from " + targetFolder + ".");
            }
        } catch (Exception ex) {
            logger.log(System.Logger.Level.WARNING, "[VoidAuth] Automatic update download failed: "
                    + ex.getMessage() + " (the server keeps running version " + currentVersion + ").");
        }
    }

    /** {@code /voidauth update} — force a check and report installed vs available version. */
    public CommandResult status() {
        VoidAuthUpdateChecker.CheckResult result = check(true);
        List<String> lines = new ArrayList<>();
        lines.add("Installed version: " + currentVersion);
        switch (result.status()) {
            case UPDATE_AVAILABLE -> {
                lines.add("Update available: " + result.info().version()
                        + " (" + result.info().releaseUrl() + ")");
                return new CommandResult(true, lines);
            }
            case UP_TO_DATE -> {
                lines.add("VoidAuth is up to date.");
                return new CommandResult(true, lines);
            }
            default -> {
                lines.add("Update check failed: " + result.detail()
                        + " (running " + currentVersion + ")");
                return new CommandResult(false, lines);
            }
        }
    }

    /** {@code /voidauth update download} — download the new jar now, verifying sha256 + size. */
    public CommandResult download() {
        VoidAuthUpdateChecker.CheckResult result = check(true);
        if (!result.updateAvailable()) {
            return new CommandResult(false, List.of("No update available to download ("
                    + result.status() + ": " + result.detail() + ")."));
        }
        try {
            Path jar = checker.download(result.info(), targetFolder);
            lastDownloaded = jar;
            lastUpdateInfo = result.info();
            return new CommandResult(true, List.of(
                    "Downloaded " + result.info().assetName() + " to " + jar + " (sha256 verified).",
                    "Restart the server to apply; the jar in use was not modified.",
                    "Run '/voidauth update apply' to stage it into the update folder for the next restart."));
        } catch (Exception ex) {
            return new CommandResult(false, List.of("Download refused: " + ex.getMessage()));
        }
    }

    /** {@code /voidauth update authorize} — persist owner authorization for the available version. */
    public CommandResult authorize() {
        VoidAuthUpdateChecker.CheckResult result = check(true);
        if (!result.updateAvailable()) {
            return new CommandResult(false, List.of("No update available; nothing to authorize ("
                    + result.status() + ": " + result.detail() + ")."));
        }
        try {
            VoidAuthUpdateAuthorization.Grant grant =
                    VoidAuthUpdateAuthorization.grant(dataFolder, result.info().version(), clock);
            return new CommandResult(true, List.of(
                    "Automatic updates authorized for VoidAuth " + grant.targetVersion()
                            + " (recorded in " + VoidAuthUpdateAuthorization.FILE_NAME
                            + " at " + grant.authorizedAt() + ").",
                    "With atualizacao.modo=BAIXAR the plugin will now download/stage updates"
                            + " automatically on restart checks."));
        } catch (IOException ex) {
            return new CommandResult(false, List.of("Could not record the authorization: " + ex.getMessage()));
        }
    }

    /** {@code /voidauth update revoke} — remove the persisted authorization. */
    public CommandResult revoke() {
        try {
            boolean removed = VoidAuthUpdateAuthorization.revoke(dataFolder);
            return new CommandResult(true, List.of(removed
                    ? "Update authorization removed; only console notices remain."
                    : "No update authorization was present."));
        } catch (IOException ex) {
            return new CommandResult(false, List.of("Could not remove the authorization: " + ex.getMessage()));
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
            return new CommandResult(false, List.of(
                    "Not authorized: run '/voidauth update authorize' first."));
        }
        Path jar = findDownloaded(grant.get());
        if (jar == null) {
            return new CommandResult(false, List.of(
                    "Nothing downloaded yet: run '/voidauth update download' first."));
        }
        if (currentJar == null) {
            return new CommandResult(true, List.of(
                    "Verified jar ready at " + jar + ".",
                    "Stop the server, remove the old " + module.assetName(currentVersion)
                            + " from " + targetFolder + ", and restart with the new jar in place."));
        }
        try {
            Path staged = VoidAuthUpdateApplier.stage(jar, currentJar);
            lastDownloaded = null;
            List<String> lines = new ArrayList<>();
            lines.add("Staged " + jar.getFileName() + " as " + staged + " (sha256 was verified at download).");
            lines.addAll(VoidAuthUpdateApplier.instructions(staged, currentJar));
            return new CommandResult(true, lines);
        } catch (IOException ex) {
            return new CommandResult(false, List.of("Could not stage the update: " + ex.getMessage()
                    + " (verified jar kept at " + jar + ")."));
        }
    }

    private Path findDownloaded(VoidAuthUpdateAuthorization.Grant grant) {
        Path remembered = lastDownloaded;
        if (remembered != null && Files.isRegularFile(remembered)) return remembered;
        Path candidate = targetFolder.resolve(module.assetName(grant.targetVersion()));
        return Files.isRegularFile(candidate) ? candidate : null;
    }
}
