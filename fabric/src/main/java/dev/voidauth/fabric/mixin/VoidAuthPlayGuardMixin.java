/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.fabric.mixin;

import dev.voidauth.fabric.VoidAuthFabric;
import net.minecraft.server.network.ServerGamePacketListenerImpl;
import net.minecraft.network.protocol.game.ServerboundChatCommandPacket;
import net.minecraft.network.protocol.game.ServerboundChatCommandSignedPacket;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/** Stops unauthenticated play packets before vanilla can apply their effects. */
@Mixin(ServerGamePacketListenerImpl.class)
public abstract class VoidAuthPlayGuardMixin {
    private boolean voidauth$blocked() {
        ServerGamePacketListenerImpl listener = (ServerGamePacketListenerImpl) (Object) this;
        return !VoidAuthFabric.isAuthenticated(listener.player.getUUID());
    }

    @Inject(method = {"handleMovePlayer", "handleMoveVehicle", "handlePlayerInput",
            "handlePlayerAction", "handleUseItemOn", "handleUseItem", "handlePunch",
            "handleAttack", "handleInteract", "handleContainerClick", "handleContainerButtonClick",
            "handleSetCreativeModeSlot", "handleSetCarriedItem", "handlePlaceRecipe",
            "handleSignUpdate", "handleEditBook", "handleChat"}, at = @At("HEAD"), cancellable = true)
    private void voidauth$guardPlay(CallbackInfo callback) {
        if (voidauth$blocked()) callback.cancel();
    }

    @Inject(method = "handleChatCommand", at = @At("HEAD"), cancellable = true)
    private void voidauth$unsignedCommand(ServerboundChatCommandPacket packet, CallbackInfo callback) {
        if (VoidAuthFabric.interceptCommand((ServerGamePacketListenerImpl) (Object) this, packet.command()))
            callback.cancel();
    }

    @Inject(method = "handleSignedChatCommand", at = @At("HEAD"), cancellable = true)
    private void voidauth$signedCommand(ServerboundChatCommandSignedPacket packet, CallbackInfo callback) {
        if (VoidAuthFabric.interceptCommand((ServerGamePacketListenerImpl) (Object) this, packet.command()))
            callback.cancel();
    }
}
