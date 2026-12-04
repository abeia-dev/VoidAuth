/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.fabric.mixin;

import dev.voidauth.fabric.VoidAuthFabric;
import dev.voidauth.fabric.VoidAuthMixedLoginState;
import dev.voidauth.core.VoidAuthProfileVerifier;
import java.util.UUID;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.login.ServerboundHelloPacket;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.Redirect;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/** Selects vanilla online authentication per connection on an offline-mode Fabric server. */
@Mixin(ServerLoginPacketListenerImpl.class)
public abstract class VoidAuthMixedLoginMixin implements VoidAuthMixedLoginState {
    @Shadow @Final private Connection connection;
    @Shadow public abstract void disconnect(Component reason);
    @Unique private boolean voidauth$classified;
    @Unique private boolean voidauth$premium;
    @Unique private UUID voidauth$expectedPremiumUuid;

    @Inject(method = "handleHello", at = @At("HEAD"), cancellable = true)
    private void voidauth$classify(ServerboundHelloPacket packet, CallbackInfo callback) {
        if (!VoidAuthFabric.mixedLoginEnabled() || voidauth$classified) return;
        callback.cancel();
        VoidAuthFabric.classifyMixedLogin(packet.name(), result -> {
            if (!connection.isConnected()) return;
            if (result == null || result.status() == null
                    || result.status() == VoidAuthProfileVerifier.Status.UNAVAILABLE
                    || result.status() == VoidAuthProfileVerifier.Status.INVALID) {
                disconnect(Component.literal(VoidAuthFabric.voidauth$translate(
                        "disconnect-verification-unavailable")));
                return;
            }
            if (result.status() != VoidAuthProfileVerifier.Status.OFFLINE
                    && (result.status() != VoidAuthProfileVerifier.Status.PREMIUM
                    || result.uuid() == null || result.name() == null
                    || !result.name().equalsIgnoreCase(packet.name()))) {
                disconnect(Component.literal(VoidAuthFabric.voidauth$translate(
                        "disconnect-original-verification-failed")));
                return;
            }
            voidauth$premium = result.status() == VoidAuthProfileVerifier.Status.PREMIUM;
            voidauth$expectedPremiumUuid = voidauth$premium ? result.uuid() : null;
            voidauth$classified = true;
            ((ServerLoginPacketListenerImpl) (Object) this).handleHello(packet);
        });
    }

    @Redirect(method = "handleHello", at = @At(value = "INVOKE",
            target = "Lnet/minecraft/server/MinecraftServer;usesAuthentication()Z"))
    private boolean voidauth$connectionOnlineMode(MinecraftServer server) {
        return VoidAuthFabric.mixedLoginEnabled() ? voidauth$premium : server.usesAuthentication();
    }

    public UUID voidauth$getExpectedPremiumUuid() { return voidauth$expectedPremiumUuid; }
}
