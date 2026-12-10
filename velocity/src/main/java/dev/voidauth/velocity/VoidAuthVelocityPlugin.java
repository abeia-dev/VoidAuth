package dev.voidauth.velocity;

import com.google.inject.Inject;
import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.Player;
import dev.voidauth.core.VoidAuthCommandHelp;
import dev.voidauth.core.VoidAuthI18n;
import dev.voidauth.core.VoidAuthMessageResolver;
import dev.voidauth.core.VoidAuthMojangDirectVerifier;
import dev.voidauth.core.VoidAuthProxyBridgeConfig;
import dev.voidauth.core.VoidAuthProfileVerifier;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Semaphore;
import net.kyori.adventure.text.Component;
import org.slf4j.Logger;

/** Velocity identity selection, protected login-server transfers, and proxy administration. */
@Plugin(id = "voidauth", name = "VoidAuth", version = PluginVersion.VERSION,
        description = "Mixed identity and login-server protection for Velocity")
public final class VoidAuthVelocityPlugin {
    private final ProxyServer proxy;
    private final Logger logger;
    private final Path dataDirectory;
    /** Provider-aware verifier (Mojang or Ely.by); built on initialize from the configuration. */
    private volatile VoidAuthProfileVerifier verifier;
    private final Semaphore lookups = new Semaphore(8);
    /** Background GitHub update checker; never part of the login flow. Null when it failed to start. */
    private VoidAuthVelocityUpdater updater;
    /** Resolves translated console lines; English-only when the language bundle cannot be loaded. */
    private volatile VoidAuthMessageResolver console = VoidAuthMessageResolver.englishOnly();
    /** Experimental login-to-lobby gate; null unless it was explicitly configured. */
    private volatile VoidAuthVelocityProxyBridge proxyBridge;
    /** Refuses backend connections when a requested bridge cannot be initialized. */
    private final VoidAuthVelocityBridgeGuard bridgeGuard = new VoidAuthVelocityBridgeGuard();
    private volatile String bridgeStatus = "starting";
    private VoidAuthVelocityLogFilter logFilter;
    /** Repeats the challenge while the login backend did not confirm the session yet. */
    private com.velocitypowered.api.scheduler.ScheduledTask proxyBridgeTask;

    @Inject public VoidAuthVelocityPlugin(ProxyServer proxy, Logger logger,
            @DataDirectory Path dataDirectory) {
        this.proxy = proxy;
        this.logger = logger;
        this.dataDirectory = dataDirectory;
    }

    @Subscribe public void onInitialize(ProxyInitializeEvent event) {
        proxy.getEventManager().register(this, bridgeGuard);
        try {
            logFilter = VoidAuthVelocityLogFilter.install();
        } catch (Throwable t) {
            logger.error("VoidAuth could not install its password log filter; backend connections "
                    + "are blocked to prevent exposing credentials.", t);
        }
        try {
            saveDefaultConfig();
        } catch (Throwable t) {
            logger.warn("VoidAuth could not write the default config.yml; built-in defaults apply.", t);
        }
        try {
            console = VoidAuthMessageResolver.from(VoidAuthI18n.load(dataDirectory));
        } catch (Throwable ignored) {
            // Fail-safe: keep the English-only resolver when the bundle cannot be loaded.
        }
        bridgeGuard.updateMessages(console);
        // Velocity's online-mode proof uses Mojang; do not classify Ely.by accounts
        // until the proxy can verify their sessions with the correct provider.
        verifier = new VoidAuthMojangDirectVerifier(Clock.systemUTC());
        logger.info(console.resolve("console.velocity.mixed-active",
                java.util.Map.of("onlineMode", String.valueOf(proxy.getConfiguration().isOnlineMode())),
                "VoidAuth mixed identity selection active; proxy online-mode={onlineMode}"));
        try {
            Path pluginsDir = dataDirectory.getParent() != null ? dataDirectory.getParent() : dataDirectory;
            updater = VoidAuthVelocityUpdater.start(dataDirectory, pluginsDir, PluginVersion.VERSION, slf4jLogger(),
                    console);
        } catch (Throwable t) {
            updater = null;
            logger.warn(console.resolve("console.update.checker-start-failed-velocity",
                    "VoidAuth update checker could not start (updates disabled, proxy unaffected)"), t);
        }
        registerCommand();
        if (logFilter != null) {
            startProxyBridge();
        } else {
            bridgeStatus = "ERROR (password log protection unavailable; backend connections blocked)";
        }
    }

    /**
     * Copies the bundled {@code velocity-default-config.yml} to {@code config.yml} in the plugin
     * data folder on the first start, so the language, the server name, the update checker and
     * the proxy bridge are configured in a real file instead of only environment variables.
     */
    private void saveDefaultConfig() throws IOException {
        Path target = dataDirectory.resolve("config.yml");
        if (Files.exists(target)) return;
        Files.createDirectories(dataDirectory);
        try (InputStream in = VoidAuthVelocityPlugin.class.getResourceAsStream("/velocity-default-config.yml")) {
            if (in == null) throw new IOException("Bundled velocity-default-config.yml is missing");
            Files.copy(in, target);
        }
    }

    /**
     * Starts the bridge that keeps a player on the login backend until the backend confirmed the
     * session. Invalid settings keep the guard closed instead of silently permitting transfers.
     * The legacy environment variables can override the YAML values.
     */
    private void startProxyBridge() {
        try {
            VoidAuthProxyBridgeConfig config = VoidAuthProxyBridgeConfig.load(
                    dataDirectory.resolve("config.yml"), dataDirectory, System.getenv());
            if (!config.enabled()) {
                bridgeStatus = "disabled (server transfers are not protected by VoidAuth)";
                logger.warn("VoidAuth proxy bridge is disabled; server transfers are not protected by VoidAuth.");
                bridgeGuard.open();
                return;
            }
            String backend = config.loginServer();
            if (proxy.getServer(backend).isEmpty())
                throw new IllegalArgumentException("The configured login server is not registered in Velocity");
            byte[] key = config.secret();
            try {
                proxyBridge = new VoidAuthVelocityProxyBridge(proxy, backend, key, logger, console);
                proxy.getEventManager().register(this, proxyBridge);
                // Velocity only delivers plugin messages of channels it knows, so the bridge
                // channel has to be registered before the backend can answer the challenge.
                proxy.getChannelRegistrar().register(VoidAuthVelocityProxyBridge.channel());
                proxyBridgeTask = proxy.getScheduler().buildTask(this, () -> {
                    try {
                        proxyBridge.refresh();
                    } catch (Throwable t) {
                        logger.warn(console.resolve("console.velocity.bridge-challenge-failed",
                                "%server_name%: the proxy bridge could not repeat the challenge."), t);
                    }
                }).repeat(2, java.util.concurrent.TimeUnit.SECONDS).schedule();
                logger.info(console.resolve("console.velocity.bridge-active",
                        java.util.Map.of("backend", backend),
                        "%server_name%: experimental proxy bridge active; transfers are locked behind "
                                + "the login backend '{backend}'."));
                bridgeStatus = "active; login server: " + backend;
                bridgeGuard.open();
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        } catch (Throwable t) {
            bridgeStatus = "ERROR (backend connections blocked; check the proxy configuration)";
            logger.error("VoidAuth proxy bridge could not start; backend connections are blocked. {}",
                    t.getMessage());
        }
    }

    /** Registers the administrative {@code /voidauth} command of the proxy. */
    private void registerCommand() {
        try {
            CommandManager commands = proxy.getCommandManager();
            CommandMeta meta = commands.metaBuilder("voidauth").plugin(this).build();
            commands.register(meta, new VoidAuthCommand());
        } catch (Throwable t) {
            logger.warn(console.resolve("console.velocity.command-register-failed",
                    java.util.Map.of("error", String.valueOf(t)),
                    "VoidAuth could not register the /voidauth command: {error}"));
        }
    }

    /**
     * Proxy administration. Players must have both the proxy permission and a bridge-confirmed
     * session; an offline nickname with a permission alone is never sufficient.
     */
    private final class VoidAuthCommand implements SimpleCommand {
        @Override public void execute(Invocation invocation) {
            String[] arguments = invocation.arguments();
            if (arguments.length == 0 || arguments[0].equalsIgnoreCase("help")) {
                if (arguments.length > 1) {
                    sendUsage(invocation, "/voidauth help");
                    return;
                }
                new VoidAuthCommandHelp(console).velocity().forEach(line ->
                        invocation.source().sendMessage(Component.text(line)));
                return;
            }
            if (arguments[0].equalsIgnoreCase("status")) {
                if (arguments.length != 1) {
                    sendUsage(invocation, "/voidauth status");
                    return;
                }
                invocation.source().sendMessage(Component.text("VoidAuth " + PluginVersion.VERSION
                        + " | identity: Mojang mixed | bridge: " + bridgeStatus));
                invocation.source().sendMessage(Component.text("Proxy players: " + proxy.getPlayerCount()
                        + " | proxy online-mode: " + proxy.getConfiguration().isOnlineMode()));
                return;
            }
            if (arguments[0].equalsIgnoreCase("reload")) {
                if (arguments.length != 1) {
                    sendUsage(invocation, "/voidauth reload");
                    return;
                }
                invocation.source().sendMessage(Component.text(reloadMessagesAndUpdater()));
                return;
            }
            if (!arguments[0].equalsIgnoreCase("update")) {
                sendUsage(invocation, "/voidauth help");
                return;
            }
            if (arguments.length > 2) {
                sendUsage(invocation, "/voidauth update [option]");
                return;
            }
            if (invocation.source() != proxy.getConsoleCommandSource()
                    && !invocation.source().hasPermission("voidauth.command.update")) {
                invocation.source().sendMessage(Component.text("VoidAuth: update permission required."));
                return;
            }
            VoidAuthVelocityUpdater currentUpdater = updater;
            if (currentUpdater == null) {
                invocation.source().sendMessage(Component.text("VoidAuth: update checker is unavailable."));
                return;
            }
            String option = arguments.length >= 2 ? arguments[1] : "status";
            currentUpdater.runUpdateAsync(option).whenComplete((result, failure) -> {
                if (failure != null) {
                    invocation.source().sendMessage(Component.text(
                            "VoidAuth: update command failed: " + failure));
                    return;
                }
                result.lines().forEach(line -> invocation.source().sendMessage(Component.text(line)));
            });
        }

        @Override public List<String> suggest(Invocation invocation) {
            String[] arguments = invocation.arguments();
            if (arguments.length <= 1) return List.of("status", "reload", "update", "help");
            if (arguments.length == 2 && arguments[0].equalsIgnoreCase("update")) {
                return VoidAuthVelocityUpdater.updateOptions();
            }
            return List.of();
        }

        @Override public boolean hasPermission(Invocation invocation) {
            // Velocity forwards a SimpleCommand to the backend when hasPermission is false.
            // Do not swallow the Paper-only management family on authenticated proxy admins.
            if (VoidAuthVelocityCommandRoute.isBackendCommand(invocation.arguments())) return false;
            if (invocation.source() == proxy.getConsoleCommandSource()) return true;
            VoidAuthVelocityProxyBridge bridge = proxyBridge;
            return invocation.source() instanceof Player player
                    && player.hasPermission("voidauth.admin")
                    && bridge != null && bridge.isAuthenticated(player);
        }

        private void sendUsage(Invocation invocation, String usage) {
            invocation.source().sendMessage(Component.text(console.resolve(
                    "usage-command", java.util.Map.of("usage", usage), "%server_name%: Usage: {usage}")));
        }
    }

    /** Reload only components that can be replaced without invalidating active bridge sessions. */
    private synchronized String reloadMessagesAndUpdater() {
        try {
            VoidAuthMessageResolver replacement = VoidAuthMessageResolver.from(VoidAuthI18n.load(dataDirectory));
            Path pluginsDir = dataDirectory.getParent() != null ? dataDirectory.getParent() : dataDirectory;
            VoidAuthVelocityUpdater next = VoidAuthVelocityUpdater.start(
                    dataDirectory, pluginsDir, PluginVersion.VERSION, slf4jLogger(), replacement);
            VoidAuthVelocityUpdater previous = updater;
            updater = next;
            console = replacement;
            bridgeGuard.updateMessages(replacement);
            VoidAuthVelocityProxyBridge bridge = proxyBridge;
            if (bridge != null) bridge.updateMessages(replacement);
            if (previous != null) {
                try {
                    previous.close();
                } catch (RuntimeException ex) {
                    logger.warn("VoidAuth could not close the previous update checker.", ex);
                }
            }
            return "VoidAuth: messages and update settings reloaded. Bridge changes require a proxy restart.";
        } catch (Exception ex) {
            logger.warn("VoidAuth could not reload messages or update settings; previous settings retained.", ex);
            return "VoidAuth: reload failed; previous settings retained. Check the proxy console.";
        }
    }

    @Subscribe public void onShutdown(ProxyShutdownEvent event) {
        proxy.getEventManager().unregisterListener(this, bridgeGuard);
        if (proxyBridgeTask != null) {
            proxyBridgeTask.cancel();
            proxyBridgeTask = null;
        }
        if (proxyBridge != null) {
            proxy.getEventManager().unregisterListener(this, proxyBridge);
            proxy.getChannelRegistrar().unregister(VoidAuthVelocityProxyBridge.channel());
            proxyBridge = null;
        }
        if (updater != null) updater.close();
        if (logFilter != null) {
            logFilter.remove();
            logFilter = null;
        }
    }

    /** Adapts the slf4j logger to {@link System.Logger} for the core update checker. */
    private System.Logger slf4jLogger() {
        return new System.Logger() {
            @Override public String getName() {
                return "VoidAuth";
            }

            @Override public boolean isLoggable(Level level) {
                return true;
            }

            @Override public void log(Level level, java.util.ResourceBundle bundle, String msg,
                    Throwable thrown) {
                switch (level) {
                    case ERROR -> logger.error(msg, thrown);
                    case WARNING -> logger.warn(msg, thrown);
                    case INFO -> logger.info(msg);
                    default -> logger.debug(msg);
                }
            }

            @Override public void log(Level level, java.util.ResourceBundle bundle, String format,
                    Object... params) {
                log(level, bundle, format, (Throwable) null);
            }
        };
    }

    @Subscribe(priority = 100) public EventTask onPreLogin(PreLoginEvent event) {
        return EventTask.async(() -> {
            if (!event.getResult().isAllowed()) return;
            VoidAuthProfileVerifier currentVerifier = verifier;
            if (currentVerifier == null) {
                deny(event);
                return;
            }
            if (!lookups.tryAcquire()) {
                event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                        Component.text("VoidAuth: account verification is busy. Try again shortly.")));
                return;
            }
            try {
                var profile = currentVerifier.lookup(event.getUsername());
                if (profile == null || profile.status() == null) {
                    deny(event);
                } else switch (profile.status()) {
                    case PREMIUM -> {
                        if (profile.uuid() != null && profile.name() != null
                                && profile.name().equalsIgnoreCase(event.getUsername()))
                            event.setResult(PreLoginEvent.PreLoginComponentResult.forceOnlineMode());
                        else deny(event);
                    }
                    case OFFLINE -> event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
                    default -> deny(event);
                }
            } catch (Exception ex) {
                deny(event);
            } finally {
                lookups.release();
            }
        });
    }

    private static void deny(PreLoginEvent event) {
        event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                Component.text("VoidAuth: account verification is unavailable. Try again later.")));
    }
}
