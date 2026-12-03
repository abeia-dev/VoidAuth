/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.velocity;

import com.google.inject.Inject;
import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.proxy.ProxyServer;
import dev.voidauth.core.VoidAuthMojangDirectVerifier;
import dev.voidauth.core.VoidAuthProfileVerifier;
import java.time.Clock;
import java.util.concurrent.Semaphore;
import net.kyori.adventure.text.Component;
import org.slf4j.Logger;

/** Optional proxy entry point; direct Paper and Fabric login do not depend on this plugin. */
@Plugin(id = "voidauth", name = "VoidAuth", version = "0.1.0",
        description = "Mixed original and offline identity selection for Velocity")
public final class VoidAuthVelocityPlugin {
    private final ProxyServer proxy;
    private final Logger logger;
    private final VoidAuthProfileVerifier verifier = new VoidAuthMojangDirectVerifier(Clock.systemUTC());
    private final Semaphore lookups = new Semaphore(8);

    @Inject public VoidAuthVelocityPlugin(ProxyServer proxy, Logger logger) {
        this.proxy = proxy;
        this.logger = logger;
    }

    @Subscribe public void onInitialize(ProxyInitializeEvent event) {
        logger.info("VoidAuth mixed identity selection active; proxy online-mode={}",
                proxy.getConfiguration().isOnlineMode());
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
