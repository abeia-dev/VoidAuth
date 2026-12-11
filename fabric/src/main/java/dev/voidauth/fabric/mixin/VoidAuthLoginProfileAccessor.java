package dev.voidauth.fabric.mixin;

import com.mojang.authlib.GameProfile;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.gen.Accessor;

@Mixin(ServerLoginPacketListenerImpl.class)
public interface VoidAuthLoginProfileAccessor {
    @Accessor("resolvedUserProfile") GameProfile voidauth$getAuthenticatedProfile();
}
