package dev.voidauth.velocity;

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
 * in use is never removed or overwritten and a restart of the proxy is always required. There is
 * no admin command on Velocity; only the console notice plus the authorized download.</p>
 */
public final class VoidAuthVelocityUpdater implements AutoCloseable {

    private static final long INITIAL_DELAY_SECONDS = 10;

    private final System.Logger logger;
    private final VoidAuthUpdateConfig.Holder config;
    private final VoidAuthUpdateManager manager;
    private final ScheduledExecutorService executor;
    private ScheduledFuture<?> task;

    private VoidAuthVelocityUpdater(System.Logger logger, VoidAuthUpdateConfig.Holder config,
            VoidAuthUpdateManager manager) {
        this.logger = logger;
        this.config = config;
        this.manager = manager;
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
        VoidAuthUpdateConfig.Holder holder = new VoidAuthUpdateConfig.Holder();
        holder.reload(dataFolder.resolve("config.yml"));
        VoidAuthUpdateChecker checker = new VoidAuthUpdateChecker(VoidAuthUpdateChecker.DEFAULT_API_URL,
                VoidAuthUpdateChecker.DEFAULT_CONNECT_TIMEOUT,
                VoidAuthUpdateChecker.DEFAULT_REQUEST_TIMEOUT,
                VoidAuthUpdateChecker.DEFAULT_CACHE_TTL, logger, Clock.systemUTC(),
                VoidAuthUpdateChecker::isAllowedUrl);
        VoidAuthUpdateManager manager = new VoidAuthUpdateManager(checker, holder, dataFolder,
                pluginsDir, null, VoidAuthUpdateChecker.Module.VELOCITY, currentVersion, logger,
                Clock.systemUTC());
        VoidAuthVelocityUpdater updater = new VoidAuthVelocityUpdater(logger, holder, manager);
        updater.start();
        return updater;
    }

    private synchronized void start() {
        if (!config.current().enabled()) {
            logger.log(System.Logger.Level.INFO,
                    "[VoidAuth] Update checks are disabled (atualizacao.habilitado=false).");
            return;
        }
        task = executor.scheduleWithFixedDelay(this::safePeriodicCheck, INITIAL_DELAY_SECONDS,
                config.current().interval().toSeconds(), TimeUnit.SECONDS);
    }

    private void safePeriodicCheck() {
        try {
            manager.runPeriodicCheck();
        } catch (Throwable t) {
            logger.log(System.Logger.Level.WARNING,
                    "[VoidAuth] Update check failed (ignored, proxy auth unaffected): " + t);
        }
    }

    @Override public synchronized void close() {
        if (task != null) task.cancel(false);
        executor.shutdownNow();
    }
}
