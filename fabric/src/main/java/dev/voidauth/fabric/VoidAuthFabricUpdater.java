package dev.voidauth.fabric;

import dev.voidauth.core.VoidAuthMessageResolver;
import dev.voidauth.core.VoidAuthUpdateActions;
import dev.voidauth.core.VoidAuthUpdateChecker;
import dev.voidauth.core.VoidAuthUpdateConfig;
import dev.voidauth.core.VoidAuthUpdateManager;
import dev.voidauth.core.VoidAuthUpdateTarget;
import java.nio.file.Path;
import java.time.Clock;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Standalone GitHub update checker for the Fabric mod.
 *
 * <p>Logs a console notice on every server start when a newer release exists. With
 * {@code atualizacao.modo: BAIXAR} and a recorded owner authorization
 * ({@code update-authorized.txt} in the {@code config/voidauth} folder) it also downloads the
 * SHA-256-verified {@code VoidAuthFabric-<version>.jar} into the {@code mods/} folder; the mod jar
 * currently in use is never removed or overwritten and a restart is always required. With
 * {@code atualizacao.modo: ATUALIZAR} the same verified download happens on every check with no
 * authorization at all (core handles that); Fabric has no update-folder staging and no restart
 * hook here, so the new jar still waits in {@code mods/} for a manual swap. Fabric has
 * no {@code /voidauth} command family, so there is no manual command here — only the console
 * notice plus the automatic download.</p>
 *
 * <p>This class is intentionally independent of {@code VoidAuthFabric}: the glue is a few lines in
 * {@code VoidAuthFabric.onInitialize} (see the integration notes in the feature report) —
 * create with {@link #start(Path, Path, String, System.Logger)} inside {@code SERVER_STARTING}
 * and {@link #close()} it in {@code SERVER_STOPPED}.</p>
 */
public final class VoidAuthFabricUpdater implements AutoCloseable {

    private static final long INITIAL_DELAY_SECONDS = 10;

    private final System.Logger logger;
    private final VoidAuthUpdateConfig.Holder config;
    private final VoidAuthUpdateManager manager;
    private final VoidAuthUpdateActions actions;
    private final VoidAuthMessageResolver console;
    private final ScheduledExecutorService executor;
    private ScheduledFuture<?> task;

    private VoidAuthFabricUpdater(System.Logger logger, VoidAuthUpdateConfig.Holder config,
            VoidAuthUpdateManager manager, VoidAuthUpdateActions actions, VoidAuthMessageResolver console) {
        this.logger = logger;
        this.config = config;
        this.manager = manager;
        this.actions = actions;
        this.console = console;
        this.executor = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "voidauth-fabric-update");
            thread.setDaemon(true);
            return thread;
        });
    }

    /**
     * Creates and starts an updater.
     *
     * @param configDir the {@code config/voidauth} folder (holds {@code config.yml} and
     *                  {@code update-authorized.txt})
     * @param modsDir   the {@code mods/} folder where the verified jar is downloaded
     * @param currentVersion the running mod version (e.g. from the mod metadata)
     * @param logger    console logger
     */
    public static VoidAuthFabricUpdater start(Path configDir, Path modsDir, String currentVersion,
            System.Logger logger) {
        return start(configDir, modsDir, currentVersion, logger, VoidAuthMessageResolver.englishOnly());
    }

    /**
     * Creates and starts an updater with translated console lines.
     *
     * @param console resolves the translated console lines; fail-safe, never null
     */
    public static VoidAuthFabricUpdater start(Path configDir, Path modsDir, String currentVersion,
            System.Logger logger, VoidAuthMessageResolver console) {
        VoidAuthUpdateConfig.Holder holder = new VoidAuthUpdateConfig.Holder();
        holder.reload(configDir.resolve("config.yml"));
        VoidAuthUpdateChecker checker = new VoidAuthUpdateChecker(VoidAuthUpdateChecker.DEFAULT_API_URL,
                VoidAuthUpdateChecker.DEFAULT_CONNECT_TIMEOUT,
                VoidAuthUpdateChecker.DEFAULT_REQUEST_TIMEOUT,
                VoidAuthUpdateChecker.DEFAULT_CACHE_TTL, logger, Clock.systemUTC(),
                VoidAuthUpdateChecker::isAllowedUrl, console);
        VoidAuthUpdateManager manager = new VoidAuthUpdateManager(checker, holder, configDir, modsDir,
                null, VoidAuthUpdateChecker.Module.FABRIC, currentVersion, logger, Clock.systemUTC(), console);
        // The command side lives in the core so Paper, Fabric and Velocity behave the same way.
        // Fabric has no update-folder staging, so the target jar is null and the actions answer
        // with the manual swap instructions.
        VoidAuthUpdateActions actions = new VoidAuthUpdateActions(checker,
                new VoidAuthUpdateTarget(VoidAuthUpdateChecker.Module.FABRIC, configDir, modsDir,
                        null, currentVersion),
                holder, console, Clock.systemUTC());
        VoidAuthFabricUpdater updater = new VoidAuthFabricUpdater(logger, holder, manager, actions, console);
        updater.start();
        return updater;
    }

    /**
     * Runs one {@code /voidauth update} option off the server thread.
     *
     * <p>{@code confirm} performs the whole chain (check, download with SHA-256 verification,
     * owner authorization and preparation) in one step; {@code status} always names the active
     * mode and the next command to run, and an unknown option is refused with the list of the
     * valid ones. The caller receives the finished lines and sends them on the server thread.</p>
     *
     * @param option the option typed by the administrator (may be empty)
     * @return the command result, completed on the updater thread
     */
    public java.util.concurrent.CompletableFuture<VoidAuthUpdateManager.CommandResult> runUpdateAsync(
            String option) {
        java.util.concurrent.CompletableFuture<VoidAuthUpdateManager.CommandResult> future =
                new java.util.concurrent.CompletableFuture<>();
        try {
            executor.execute(() -> {
                try {
                    future.complete(actions.run(option));
                } catch (Throwable t) {
                    future.complete(new VoidAuthUpdateManager.CommandResult(false,
                            java.util.List.of(console.resolve("console.update.command-failed",
                                    java.util.Map.of("error", String.valueOf(t)),
                                    "update command failed: {error}"))));
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            future.complete(new VoidAuthUpdateManager.CommandResult(false,
                    java.util.List.of(console.resolve("console.update.command-failed",
                            java.util.Map.of("error", String.valueOf(ex)),
                            "update command failed: {error}"))));
        }
        return future;
    }

    /** The options accepted by {@code /voidauth update}, in the order the help lists them. */
    public static java.util.List<String> updateOptions() {
        return java.util.List.of("status", "confirm", "download", "authorize", "revoke", "apply", "help");
    }

    private synchronized void start() {
        if (!config.current().enabled()) {
            logger.log(System.Logger.Level.INFO, console.resolve("console.update.checks-disabled",
                    "[VoidAuth] Update checks are disabled (atualizacao.habilitado=false)."));
            return;
        }
        if (config.current().mode() == VoidAuthUpdateConfig.Mode.ATUALIZAR) {
            logger.log(System.Logger.Level.WARNING, console.resolve("console.update.atualizar-active-fabric",
                    "[VoidAuth] atualizacao.modo=ATUALIZAR is active: new releases are downloaded and"
                            + " SHA-256 verified automatically with no authorization. Fabric cannot apply"
                            + " them itself: swap the jar in mods/ and restart manually."));
            logger.log(System.Logger.Level.WARNING, console.resolve("console.update.atualizar-warning",
                    "[VoidAuth] WARNING: ATUALIZAR is recommended ONLY for Pterodactyl-style panels that"
                            + " restart the server automatically. A server started from a normal terminal will"
                            + " stay offline until someone starts it again."));
        }
        task = executor.scheduleWithFixedDelay(this::safePeriodicCheck, INITIAL_DELAY_SECONDS,
                config.current().interval().toSeconds(), TimeUnit.SECONDS);
    }

    private void safePeriodicCheck() {
        try {
            manager.runPeriodicCheck();
        } catch (Throwable t) {
            logger.log(System.Logger.Level.WARNING, console.resolve("console.update.check-failed-ignored-fabric",
                    java.util.Map.of("error", String.valueOf(t)),
                    "[VoidAuth] Update check failed (ignored, authentication unaffected): {error}"));
        }
    }

    @Override public synchronized void close() {
        if (task != null) task.cancel(false);
        executor.shutdownNow();
    }
}
