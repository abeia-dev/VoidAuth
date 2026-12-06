package dev.voidauth.velocity;

import com.google.inject.Inject;
import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.ProxyServer;
import dev.voidauth.core.VoidAuthI18n;
import dev.voidauth.core.VoidAuthMessageResolver;
import dev.voidauth.core.VoidAuthMojangDirectVerifier;
import dev.voidauth.core.VoidAuthProfileVerifier;
import java.nio.file.Path;
import java.time.Clock;
import java.util.concurrent.Semaphore;
import net.kyori.adventure.text.Component;
import org.slf4j.Logger;

/** Optional proxy entry point; direct Paper and Fabric login do not depend on this plugin. */
@Plugin(id = "voidauth", name = "VoidAuth", version = PluginVersion.VERSION,
        description = "Mixed original and offline identity selection for Velocity")
public final class VoidAuthVelocityPlugin {
    private final ProxyServer proxy;
    private final Logger logger;
    private final Path dataDirectory;
    private final VoidAuthProfileVerifier verifier = new VoidAuthMojangDirectVerifier(Clock.systemUTC());
    private final Semaphore lookups = new Semaphore(8);
    /** Background GitHub update checker; never part of the login flow. Null when it failed to start. */
    private VoidAuthVelocityUpdater updater;
    /** Resolves translated console lines; English-only when the language bundle cannot be loaded. */
    private volatile VoidAuthMessageResolver console = VoidAuthMessageResolver.englishOnly();

    @Inject public VoidAuthVelocityPlugin(ProxyServer proxy, Logger logger,
            @DataDirectory Path dataDirectory) {
        this.proxy = proxy;
        this.logger = logger;
        this.dataDirectory = dataDirectory;
    }

    @Subscribe public void onInitialize(ProxyInitializeEvent event) {
        try {
            console = VoidAuthMessageResolver.from(VoidAuthI18n.load(dataDirectory));
        } catch (Throwable ignored) {
            // Fail-safe: keep the English-only resolver when the bundle cannot be loaded.
        }
        logger.info(console.resolve("console.velocity.mixed-active",
                java.util.Map.of("onlineMode", String.valueOf(proxy.getConfiguration().isOnlineMode())),
                "VoidAuth mixed identity selection active; proxy online-mode={onlineMode}"));
        try {
            Path pluginsDir = dataDirectory.getParent() != null ? dataDirectory.getParent() : dataDirectory;
            String version = VoidAuthVelocityPlugin.class.getAnnotation(Plugin.class).version();
            updater = VoidAuthVelocityUpdater.start(dataDirectory, pluginsDir, version, slf4jLogger(),
                    console);
        } catch (Throwable t) {
            updater = null;
            logger.warn(console.resolve("console.update.checker-start-failed-velocity",
                    "VoidAuth update checker could not start (updates disabled, proxy unaffected)"), t);
        }
    }

    @Subscribe public void onShutdown(ProxyShutdownEvent event) {
        if (updater != null) updater.close();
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
            if (!lookups.tryAcquire()) {
                event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                        Component.text("VoidAuth: account verification is busy. Try again shortly.")));
                return;
            }
            try {
                var profile = verifier.lookup(event.getUsername());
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
