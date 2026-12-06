package dev.voidauth.fabric;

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
    private final VoidAuthMessageResolver console;
    private final ScheduledExecutorService executor;
    private ScheduledFuture<?> task;

    private VoidAuthFabricUpdater(System.Logger logger, VoidAuthUpdateConfig.Holder config,
            VoidAuthUpdateManager manager, VoidAuthMessageResolver console) {
        this.logger = logger;
        this.config = config;
        this.manager = manager;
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
        VoidAuthFabricUpdater updater = new VoidAuthFabricUpdater(logger, holder, manager, console);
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
