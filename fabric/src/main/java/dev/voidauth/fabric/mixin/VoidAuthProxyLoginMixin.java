/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.fabric.mixin;

import com.mojang.authlib.GameProfile;
import dev.voidauth.fabric.VoidAuthFabric;
import java.util.concurrent.CompletableFuture;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/** Holds the login until the signed Velocity profile has been checked against Mojang. */
@Mixin(ServerLoginPacketListenerImpl.class)
public abstract class VoidAuthProxyLoginMixin {
    @Shadow @Final private Connection connection;
    @Shadow public abstract void disconnect(Component reason);
    @Unique private CompletableFuture<Boolean> voidauth$proxyCheck;

    @Inject(method = "verifyLoginAndFinishConnectionSetup", at = @At("HEAD"), cancellable = true)
    private void voidauth$verifyForwardedProfile(GameProfile profile, CallbackInfo callback) {
        if (!VoidAuthFabric.proxyLoginEnabled()) return;
        if (voidauth$proxyCheck == null)
            voidauth$proxyCheck = VoidAuthFabric.verifyProxyProfile(profile.name(), profile.id());
        if (!voidauth$proxyCheck.isDone()) {
            callback.cancel();
            return;
        }
        if (!Boolean.TRUE.equals(voidauth$proxyCheck.getNow(false))) {
            callback.cancel();
            if (connection.isConnected()) disconnect(Component.literal(
                    VoidAuthFabric.voidauth$translate("disconnect-original-verification-failed")));
        }
    }
}
