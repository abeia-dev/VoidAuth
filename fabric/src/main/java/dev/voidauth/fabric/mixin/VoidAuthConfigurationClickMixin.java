/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.fabric.mixin;

import dev.voidauth.fabric.VoidAuthFabric;
import net.minecraft.network.protocol.common.ServerboundCustomClickActionPacket;
import net.minecraft.server.network.ServerCommonPacketListenerImpl;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(ServerCommonPacketListenerImpl.class)
public abstract class VoidAuthConfigurationClickMixin {
    @Inject(method = "handleCustomClickAction", at = @At("HEAD"), cancellable = true)
    private void voidauth$preJoinClick(ServerboundCustomClickActionPacket packet, CallbackInfo callback) {
        if (VoidAuthFabric.interceptPreJoinClick((ServerCommonPacketListenerImpl) (Object) this, packet))
            callback.cancel();
    }
}
