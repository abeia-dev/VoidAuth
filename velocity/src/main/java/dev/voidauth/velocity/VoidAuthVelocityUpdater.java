package dev.voidauth.velocity;

import dev.voidauth.core.VoidAuthMessageResolver;
import dev.voidauth.core.VoidAuthUpdateChecker;
import dev.voidauth.core.VoidAuthUpdateConfig;
import dev.voidauth.core.VoidAuthUpdateManager;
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
    private final VoidAuthMessageResolver console;
    private final ScheduledExecutorService executor;
    private ScheduledFuture<?> task;

    private VoidAuthVelocityUpdater(System.Logger logger, VoidAuthUpdateConfig.Holder config,
            VoidAuthUpdateManager manager, VoidAuthMessageResolver console) {
        this.logger = logger;
        this.config = config;
        this.manager = manager;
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
        VoidAuthVelocityUpdater updater = new VoidAuthVelocityUpdater(logger, holder, manager, console);
        updater.start();
        return updater;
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
