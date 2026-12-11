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
import dev.voidauth.core.VoidAuthConfigMigrator;
import dev.voidauth.core.VoidAuthCommandHelp;
import dev.voidauth.core.VoidAuthI18n;
import dev.voidauth.core.VoidAuthMessageResolver;
import dev.voidauth.core.VoidAuthMojangDirectVerifier;
import dev.voidauth.core.VoidAuthProxyBridgeConfig;
import dev.voidauth.core.VoidAuthProfileVerifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Arrays;
import java.util.List;
import net.kyori.adventure.text.Component;
import org.slf4j.Logger;

/** Velocity identity selection, protected login-server transfers, and proxy administration. */
@Plugin(id = "voidauth", name = "VoidAuth", version = PluginVersion.VERSION,
        description = "Mixed identity and login-server protection for Velocity")
public final class VoidAuthVelocityPlugin {
    private final ProxyServer proxy;
    private final Logger logger;
    private final Path dataDirectory;
    /** Mojang profile lookup for the mixed identity mode. */
    private volatile VoidAuthProfileVerifier verifier;
    private volatile VoidAuthVelocitySettings settings;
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
        Path configFile = dataDirectory.resolve("config.yml");
        if (Files.notExists(configFile)) migrateConfig();
        try {
            console = VoidAuthMessageResolver.from(VoidAuthI18n.load(dataDirectory));
        } catch (Throwable ignored) {
            // Fail-safe: keep the English-only resolver when the bundle cannot be loaded.
        }
        bridgeGuard.updateMessages(console);
        // Velocity's online-mode proof uses Mojang; do not classify Ely.by accounts
        // until the proxy can verify their sessions with the correct provider.
        try {
            VoidAuthVelocitySettings configured = VoidAuthVelocitySettings.load(configFile);
            if (configured.getIdentityMode() == VoidAuthVelocitySettings.IdentityMode.MIXED) {
                verifier = new VoidAuthMojangDirectVerifier(Clock.systemUTC());
                logger.info(console.resolve("console.velocity.mixed-active",
                        java.util.Map.of("onlineMode", String.valueOf(proxy.getConfiguration().isOnlineMode())),
                        "VoidAuth mixed identity selection active; proxy online-mode={onlineMode}"));
            } else {
                logger.info("VoidAuth identity.mode=ONLINE; Velocity requires a Mojang session for every login.");
            }
            settings = configured;
        } catch (IllegalArgumentException ex) {
            logger.error("VoidAuth could not load its Velocity settings; login is blocked. {}", ex.getMessage());
        }
        registerCommand();
        if (logFilter != null && settings != null) {
            startProxyBridge(configFile, settings);
        } else {
            bridgeStatus = settings == null
                    ? "ERROR (invalid config.yml; logins blocked)"
                    : "ERROR (password log protection unavailable; backend connections blocked)";
        }
        try {
            Path pluginsDir = dataDirectory.getParent() != null ? dataDirectory.getParent() : dataDirectory;
            updater = VoidAuthVelocityUpdater.start(dataDirectory, pluginsDir, PluginVersion.VERSION, slf4jLogger(),
                    console);
        } catch (Throwable t) {
            updater = null;
            logger.warn(console.resolve("console.update.checker-start-failed-velocity",
                    "VoidAuth update checker could not start (updates disabled, proxy unaffected)"), t);
        }
    }

    private void migrateConfig() {
        VoidAuthConfigMigrator.migrate(dataDirectory, PluginVersion.VERSION,
                VoidAuthConfigMigrator.localizedTemplate(dataDirectory.resolve("config.yml"),
                        "/velocity-default-config-{lang}.yml", "/velocity-default-config.yml"),
                slf4jLogger(), console);
    }

    /**
     * Starts the bridge that keeps a player on the login backend until the backend confirmed the
     * session. Invalid settings keep the guard closed instead of silently permitting transfers.
     * The legacy environment variables can override the YAML values.
     */
    private void startProxyBridge(Path configFile, VoidAuthVelocitySettings configured) {
        try {
            VoidAuthProxyBridgeConfig config = VoidAuthProxyBridgeConfig.load(
                    configFile, dataDirectory, System.getenv());
            // Validate the old file before migration so a malformed bridge cannot be
            // replaced by the template's disabled default.
            migrateConfig();
            if (!config.enabled()) {
                bridgeStatus = "disabled (server transfers are not protected by VoidAuth)";
                logger.warn("VoidAuth proxy bridge is disabled; server transfers are not protected by VoidAuth.");
                bridgeGuard.open();
                return;
            }
            String backend = config.loginServer();
            if (proxy.getServer(backend).isEmpty())
                throw new IllegalArgumentException("The configured login server is not registered in Velocity");
            var destination = configured.transferTarget(proxy, backend);
            byte[] key = config.secret();
            try {
                proxyBridge = new VoidAuthVelocityProxyBridge(proxy, backend, key, logger, console, destination);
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
                }).repeat(configured.getBridgeRetrySeconds(), java.util.concurrent.TimeUnit.SECONDS).schedule();
                logger.info(console.resolve("console.velocity.bridge-active",
                        java.util.Map.of("backend", backend),
                        "%server_name%: experimental proxy bridge active; transfers are locked behind "
                                + "the login backend '{backend}'."));
                bridgeStatus = "active; login server: " + backend;
                if (destination != null)
                    bridgeStatus += "; automatic destination: " + destination.getServerInfo().getName();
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
                VoidAuthVelocitySettings current = settings;
                String identity = current != null && current.getIdentityMode() == VoidAuthVelocitySettings.IdentityMode.ONLINE
                        ? "Mojang online only" : "Mojang mixed";
                if (current == null && !bridgeStatus.equals("starting")) identity = "unavailable";
                invocation.source().sendMessage(Component.text("VoidAuth " + PluginVersion.VERSION
                        + " | identity: " + identity + " | bridge: " + bridgeStatus));
                if (current != null) {
                    invocation.source().sendMessage(Component.text("Profile lookup limit: " + current.getMaxParallelLookups()
                            + " | bridge retry interval: " + current.getBridgeRetrySeconds() + "s"));
                }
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
            if (arguments[0].equalsIgnoreCase("import") || arguments[0].equalsIgnoreCase("export")) {
                // Accounts live on the backend; players without proxy-admin rights are forwarded
                // there by hasPermission below, so this branch answers console/proxy admins.
                invocation.source().sendMessage(Component.text(console.resolve(
                        "command-import-backend-only", java.util.Map.of(),
                        "VoidAuth: imports and exports run on the backend server, where the accounts live. Run /voidauth import there.")));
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
                invocation.source().sendMessage(Component.text(console.resolve(
                        "command-update-permission", java.util.Map.of(),
                        "VoidAuth: update permission required.")));
                return;
            }
            VoidAuthVelocityUpdater currentUpdater = updater;
            if (currentUpdater == null) {
                invocation.source().sendMessage(Component.text(console.resolve(
                        "command-update-unavailable", java.util.Map.of(),
                        "VoidAuth: update checker is unavailable.")));
                return;
            }
            String option = arguments.length >= 2 ? arguments[1] : "status";
            currentUpdater.runUpdateAsync(option).whenComplete((result, failure) -> {
                if (failure != null) {
                    invocation.source().sendMessage(Component.text(console.resolve(
                            "command-update-failed", java.util.Map.of("error", String.valueOf(failure)),
                            "VoidAuth: update command failed: {error}")));
                    return;
                }
                result.lines().forEach(line -> invocation.source().sendMessage(Component.text(line)));
            });
        }

        @Override public List<String> suggest(Invocation invocation) {
            String[] arguments = invocation.arguments();
            if (arguments.length <= 1) return List.of("status", "reload", "update", "import", "export", "help");
            if (arguments.length == 2 && arguments[0].equalsIgnoreCase("update")) {
                return VoidAuthVelocityUpdater.updateOptions();
            }
            return List.of();
        }

        @Override public boolean hasPermission(Invocation invocation) {
            // The console always reaches execute() (import/export answer there with the
            // backend-only explanation instead of a forwarding failure).
            if (invocation.source() == proxy.getConsoleCommandSource()) return true;
            // Velocity forwards a SimpleCommand to the backend when hasPermission is false.
            // Do not swallow the Paper-only management family on authenticated proxy admins.
            if (VoidAuthVelocityCommandRoute.isBackendCommand(invocation.arguments())) return false;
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
            // Relocalize the config comments when the language changed (same as on Bukkit).
            migrateConfig();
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
            return "VoidAuth: messages and update settings reloaded. Identity and bridge changes require a proxy restart.";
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
            VoidAuthVelocitySettings current = settings;
            if (current == null) {
                deny(event);
                return;
            }
            if (current.getIdentityMode() == VoidAuthVelocitySettings.IdentityMode.ONLINE) {
                event.setResult(PreLoginEvent.PreLoginComponentResult.forceOnlineMode());
                return;
            }
            VoidAuthProfileVerifier currentVerifier = verifier;
            var lookups = current.getLookups();
            if (!lookups.tryAcquire()) {
                event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                        Component.text(console.resolve("disconnect-verification-busy", java.util.Map.of(),
                                "VoidAuth: account verification is busy. Try again shortly."))));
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

    private void deny(PreLoginEvent event) {
        event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                Component.text(console.resolve("kick-name-verification-unavailable", java.util.Map.of(),
                        "VoidAuth: account verification is unavailable. Try again later."))));
    }
}
