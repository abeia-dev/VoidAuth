package dev.voidauth.bukkit;

import dev.voidauth.core.VoidAuthMessageResolver;
import dev.voidauth.core.VoidAuthUpdateActions;
import dev.voidauth.core.VoidAuthUpdateChecker;
import dev.voidauth.core.VoidAuthUpdateConfig;
import dev.voidauth.core.VoidAuthUpdateManager;
import dev.voidauth.core.VoidAuthUpdateTarget;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import org.bukkit.Bukkit;
import org.bukkit.command.CommandSender;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Background GitHub update checks for the Paper plugin plus the {@code /voidauth update} command.
 *
 * <p>The first check runs a few seconds after startup (never on the main thread) and then every
 * {@code atualizacao.intervalo-minutos}. A console notice is logged on every start when a newer
 * release exists, regardless of the mode. With {@code modo: BAIXAR} the new jar is downloaded
 * (SHA-256 verified) and staged into {@code plugins/update/} only while the owner authorization
 * ({@code update-authorized.txt}) exists; the jar in use is never touched and a restart is always
 * required. With {@code modo: ATUALIZAR} the same download/staging happens on every check with no
 * authorization at all, and once the release is staged the server restarts itself (graceful
 * {@link Bukkit#shutdown()} from the scheduler) so the staged jar is applied on the next start;
 * a failed download/verify/staging never restarts the server. Every failure is logged and
 * swallowed: updates never interfere with authentication or the login flow, and no message is
 * ever sent to pending/authenticating players.</p>
 */
public final class VoidAuthBukkitUpdater {

    private static final long INITIAL_DELAY_SECONDS = 10;
    private static final long RELOAD_DELAY_SECONDS = 2;

    private final JavaPlugin plugin;
    private final VoidAuthUpdateManager manager;
    private final VoidAuthUpdateChecker checker;
    private final VoidAuthUpdateActions actions;
    private final VoidAuthUpdateConfig.Holder updateConfig;
    private final VoidAuthMessageResolver console;
    private final ScheduledExecutorService executor;
    private ScheduledFuture<?> task;

    public VoidAuthBukkitUpdater(JavaPlugin plugin, Path dataFolder, Path pluginsFolder, Path currentJar,
            String currentVersion) {
        this(plugin, dataFolder, pluginsFolder, currentJar, currentVersion,
                VoidAuthMessageResolver.englishOnly());
    }

    /**
     * @param console resolves the translated console lines and update-command results; fail-safe,
     *                never null (the plugin passes a resolver backed by the configured language)
     */
    public VoidAuthBukkitUpdater(JavaPlugin plugin, Path dataFolder, Path pluginsFolder, Path currentJar,
            String currentVersion, VoidAuthMessageResolver console) {
        this.plugin = plugin;
        this.console = java.util.Objects.requireNonNull(console, "console");
        this.updateConfig = new VoidAuthUpdateConfig.Holder();
        updateConfig.reload(dataFolder.resolve("config.yml"));
        Path targetFolder = pluginsFolder != null ? pluginsFolder : dataFolder;
        this.checker = new VoidAuthUpdateChecker(VoidAuthUpdateChecker.DEFAULT_API_URL,
                VoidAuthUpdateChecker.DEFAULT_CONNECT_TIMEOUT,
                VoidAuthUpdateChecker.DEFAULT_REQUEST_TIMEOUT,
                VoidAuthUpdateChecker.DEFAULT_CACHE_TTL, pluginLogger(plugin),
                Clock.systemUTC(), VoidAuthUpdateChecker::isAllowedUrl, console);
        this.manager = new VoidAuthUpdateManager(
                checker,
                updateConfig, dataFolder, targetFolder, currentJar,
                VoidAuthUpdateChecker.Module.BUKKIT, currentVersion, pluginLogger(plugin),
                Clock.systemUTC(), console);
        // The command side lives in the core so Paper, Fabric and Velocity behave the same way:
        // one action per option, the owner's own command is the authorization, and an invalid
        // option lists the valid ones instead of silently repeating the status.
        this.actions = new VoidAuthUpdateActions(checker,
                new VoidAuthUpdateTarget(VoidAuthUpdateChecker.Module.BUKKIT, dataFolder,
                        targetFolder, currentJar, currentVersion),
                updateConfig, console, Clock.systemUTC());
        this.executor = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "voidauth-update");
            thread.setDaemon(true);
            return thread;
        });
    }

    /** Starts the periodic checks; a no-op when {@code atualizacao.habilitado=false}. */
    public synchronized void start() {
        VoidAuthUpdateConfig config = updateConfig.current();
        if (!config.enabled()) {
            plugin.getLogger().info(console.resolve("console.update.checks-disabled-bukkit",
                    "VoidAuth update checks are disabled (atualizacao.habilitado=false)."));
            return;
        }
        if (config.mode() == VoidAuthUpdateConfig.Mode.ATUALIZAR) {
            plugin.getLogger().warning(console.resolve("console.update.atualizar-active-bukkit",
                    "%server_name%: atualizacao.modo=ATUALIZAR is active: new releases are"
                            + " downloaded, SHA-256 verified and staged automatically with no authorization,"
                            + " and the server restarts itself to apply them."));
            plugin.getLogger().warning(console.resolve("console.update.atualizar-warning-bukkit",
                    "%server_name%: WARNING: ATUALIZAR is recommended ONLY for Pterodactyl-style"
                            + " panels that restart the server automatically. A server started from a normal"
                            + " terminal will stay offline until someone starts it again."));
        }
        task = executor.scheduleWithFixedDelay(this::safePeriodicCheck, INITIAL_DELAY_SECONDS,
                config.interval().toSeconds(), TimeUnit.SECONDS);
    }

    /** Re-reads the {@code atualizacao} section (called by {@code /voidauth reload}) and re-checks now. */
    public synchronized void reload() {
        Path configFile = plugin.getDataFolder().toPath().resolve("config.yml");
        try {
            updateConfig.reload(configFile);
        } catch (RuntimeException ex) {
            plugin.getLogger().warning(console.resolve("console.update.reload-config-failed",
                    java.util.Map.of("error", String.valueOf(ex.getMessage())),
                    "Could not re-read the update settings: {error}"));
        }
        if (task != null) task.cancel(false);
        VoidAuthUpdateConfig config = updateConfig.current();
        if (!config.enabled()) {
            plugin.getLogger().info(console.resolve("console.update.checks-disabled-reload",
                    "VoidAuth update checks are disabled after reload."));
            return;
        }
        task = executor.scheduleWithFixedDelay(this::safePeriodicCheck, RELOAD_DELAY_SECONDS,
                config.interval().toSeconds(), TimeUnit.SECONDS);
    }

    /** Stops the background checks. */
    public synchronized void shutdown() {
        if (task != null) task.cancel(false);
        executor.shutdownNow();
    }

    private void safePeriodicCheck() {
        try {
            manager.runPeriodicCheck();
            restartIfUpdateStaged();
        } catch (Throwable t) {
            plugin.getLogger().warning(console.resolve("console.update.check-failed-ignored-bukkit",
                    java.util.Map.of("error", String.valueOf(t)),
                    "VoidAuth update check failed (ignored, auth unaffected): {error}"));
        }
    }

    /**
     * With {@code modo: ATUALIZAR}, a freshly staged update triggers an automatic restart: a
     * console line first, then a graceful {@link Bukkit#shutdown()} scheduled onto the main
     * thread (this check runs on the "voidauth-update" thread, which must not call Bukkit API
     * directly). The staged jar in {@code plugins/update/} is swapped in by the server itself
     * on the next start (see {@code VoidAuthUpdateApplier}); the jar in use is never touched.
     * When nothing was staged (no update, AVISAR/BAIXAR mode, or a failed download) this is a
     * no-op and the server keeps running.
     */
    private void restartIfUpdateStaged() {
        var staged = manager.consumeStagedUpdate();
        if (staged.isEmpty()) return;
        String version = staged.get().version();
        plugin.getLogger().warning(console.resolve("console.update.restarting",
                java.util.Map.of("version", version),
                "%server_name%: update {version} staged; restarting the server now."));
        try {
            Bukkit.getScheduler().runTask(plugin, () -> {
                if (plugin.isEnabled()) Bukkit.shutdown();
            });
        } catch (Throwable t) {
            // fail-safe: the staged update stays in plugins/update/ and applies on the next start
            plugin.getLogger().warning(console.resolve("console.update.restart-schedule-failed",
                    java.util.Map.of("error", String.valueOf(t.getMessage())),
                    "%server_name%: could not schedule the automatic restart ({error});"
                            + " the staged update will apply on the next start."));
        }
    }

    /**
     * Handles {@code /voidauth update [status|confirm|download|authorize|revoke|apply|help]}
     * asynchronously and answers the sender on the main thread. Permission
     * {@code voidauth.command.update} is checked by the caller.
     *
     * <p>{@code confirm} performs the whole chain (check, download with SHA-256 verification,
     * owner authorization and staging) in one step; {@code status} always names the active mode
     * and the next command to run, and an unknown option is refused with the list of the valid
     * ones.</p>
     */
    public void handleCommand(CommandSender sender, String[] args) {
        String sub = args.length >= 2 ? args[1] : "";
        Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
            VoidAuthUpdateManager.CommandResult result;
            try {
                result = actions.run(sub);
            } catch (Throwable t) {
                result = new VoidAuthUpdateManager.CommandResult(false,
                        List.of(console.resolve("console.update.command-failed",
                                java.util.Map.of("error", String.valueOf(t)),
                                "update command failed: {error}")));
            }
            VoidAuthUpdateManager.CommandResult outcome = result;
            if (plugin.isEnabled()) {
                Bukkit.getScheduler().runTask(plugin, () -> outcome.lines()
                        .forEach(line -> sender.sendMessage(
                                ((VoidAuthBukkitPlugin) plugin).currentMessages().prefixedLine(line))));
            }
        });
    }

    /** Adapts the plugin's java.util.logging.Logger to {@link System.Logger} for the core. */
    private static System.Logger pluginLogger(JavaPlugin plugin) {
        java.util.logging.Logger jul = plugin.getLogger();
        return new System.Logger() {
            @Override public String getName() {
                return "VoidAuth";
            }

            @Override public boolean isLoggable(Level level) {
                return true;
            }

            @Override public void log(Level level, java.util.ResourceBundle bundle, String msg,
                    Throwable thrown) {
                jul.log(toJul(level), msg, thrown);
            }

            @Override public void log(Level level, java.util.ResourceBundle bundle, String format,
                    Object... params) {
                jul.log(toJul(level), formatParams(format, params));
            }

            private java.util.logging.Level toJul(Level level) {
                return switch (level) {
                    case ERROR -> java.util.logging.Level.SEVERE;
                    case WARNING -> java.util.logging.Level.WARNING;
                    case INFO -> java.util.logging.Level.INFO;
                    default -> java.util.logging.Level.FINE;
                };
            }

            private String formatParams(String format, Object... params) {
                if (params == null || params.length == 0) return format;
                String result = format;
                for (Object param : params) {
                    result = result.replaceFirst("\\{\\}", java.util.regex.Matcher.quoteReplacement(
                            String.valueOf(param)));
                }
                return result;
            }
        };
    }
}
