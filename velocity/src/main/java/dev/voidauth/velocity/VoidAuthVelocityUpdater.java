package dev.voidauth.velocity;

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
 * Standalone GitHub update checker for the Velocity proxy plugin.
 *
 * <p>Logs a console notice on every proxy start when a newer release exists. With
 * {@code atualizacao.modo: BAIXAR} and a recorded owner authorization
 * ({@code update-authorized.txt} in the {@code plugins/voidauth} folder) it also downloads the
 * SHA-256-verified {@code VoidAuthVelocity-<version>.jar} next to the running plugin jar; the jar
 * in use is never removed or overwritten and a restart of the proxy is always required. With
 * {@code atualizacao.modo: ATUALIZAR} the same verified download happens on every check with no
 * authorization at all (core handles that); Velocity has no update-folder staging and no restart
 * hook here, so the new jar still waits next to the running one for a manual swap. There is
 * no admin command on Velocity; only the console notice plus the automatic download.</p>
 */
public final class VoidAuthVelocityUpdater implements AutoCloseable {

    private static final long INITIAL_DELAY_SECONDS = 10;

    private final System.Logger logger;
    private final VoidAuthUpdateConfig.Holder config;
    private final VoidAuthUpdateManager manager;
    private final VoidAuthUpdateActions actions;
    private final VoidAuthMessageResolver console;
    private final ScheduledExecutorService executor;
    private ScheduledFuture<?> task;

    private VoidAuthVelocityUpdater(System.Logger logger, VoidAuthUpdateConfig.Holder config,
            VoidAuthUpdateManager manager, VoidAuthUpdateActions actions, VoidAuthMessageResolver console) {
        this.logger = logger;
        this.config = config;
        this.manager = manager;
        this.actions = actions;
        this.console = console;
        this.executor = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "voidauth-velocity-update");
            thread.setDaemon(true);
            return thread;
        });
    }

    /**
     * Creates and starts an updater.
     *
     * @param dataFolder the {@code plugins/voidauth} data folder (holds {@code config.yml} and
     *                   {@code update-authorized.txt})
     * @param pluginsDir the {@code plugins/} folder where the verified jar is downloaded
     * @param currentVersion the running plugin version
     * @param logger console logger
     */
    public static VoidAuthVelocityUpdater start(Path dataFolder, Path pluginsDir, String currentVersion,
            System.Logger logger) {
        return start(dataFolder, pluginsDir, currentVersion, logger, VoidAuthMessageResolver.englishOnly());
    }

    /**
     * Creates and starts an updater with translated console lines.
     *
     * @param console resolves the translated console lines; fail-safe, never null
     */
    public static VoidAuthVelocityUpdater start(Path dataFolder, Path pluginsDir, String currentVersion,
            System.Logger logger, VoidAuthMessageResolver console) {
        VoidAuthUpdateConfig.Holder holder = new VoidAuthUpdateConfig.Holder();
        holder.reload(dataFolder.resolve("config.yml"));
        VoidAuthUpdateChecker checker = new VoidAuthUpdateChecker(VoidAuthUpdateChecker.DEFAULT_API_URL,
                VoidAuthUpdateChecker.DEFAULT_CONNECT_TIMEOUT,
                VoidAuthUpdateChecker.DEFAULT_REQUEST_TIMEOUT,
                VoidAuthUpdateChecker.DEFAULT_CACHE_TTL, logger, Clock.systemUTC(),
                VoidAuthUpdateChecker::isAllowedUrl, console);
        VoidAuthUpdateManager manager = new VoidAuthUpdateManager(checker, holder, dataFolder,
                pluginsDir, null, VoidAuthUpdateChecker.Module.VELOCITY, currentVersion, logger,
                Clock.systemUTC(), console);
        // The command side lives in the core so Paper, Fabric and Velocity behave the same way.
        // Velocity has no update-folder staging, so the target jar is null and the actions answer
        // with the manual swap instructions.
        VoidAuthUpdateActions actions = new VoidAuthUpdateActions(checker,
                new VoidAuthUpdateTarget(VoidAuthUpdateChecker.Module.VELOCITY, dataFolder, pluginsDir,
                        null, currentVersion),
                holder, console, Clock.systemUTC());
        VoidAuthVelocityUpdater updater = new VoidAuthVelocityUpdater(logger, holder, manager, actions, console);
        updater.start();
        return updater;
    }

    /**
     * Runs one {@code /voidauth update} option off the proxy thread.
     *
     * <p>{@code confirm} performs the whole chain (check, download with SHA-256 verification,
     * owner authorization and preparation) in one step; {@code status} always names the active
     * mode and the next command to run, and an unknown option is refused with the list of the
     * valid ones. The caller receives the finished lines and sends them to the command source.</p>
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
            logger.log(System.Logger.Level.WARNING, console.resolve("console.update.atualizar-active-velocity",
                    "[VoidAuth] atualizacao.modo=ATUALIZAR is active: new releases are downloaded and"
                            + " SHA-256 verified automatically with no authorization. Velocity cannot apply"
                            + " them itself: swap the jar in plugins/ and restart manually."));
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
            logger.log(System.Logger.Level.WARNING, console.resolve("console.update.check-failed-ignored-velocity",
                    java.util.Map.of("error", String.valueOf(t)),
                    "[VoidAuth] Update check failed (ignored, proxy auth unaffected): {error}"));
        }
    }

    @Override public synchronized void close() {
        if (task != null) task.cancel(false);
        executor.shutdownNow();
    }
}
