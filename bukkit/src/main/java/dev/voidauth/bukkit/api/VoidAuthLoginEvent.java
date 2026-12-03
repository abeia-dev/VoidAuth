/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.bukkit.api;

import java.util.UUID;
import org.bukkit.entity.Player;
import org.bukkit.event.HandlerList;
import org.bukkit.event.player.PlayerEvent;

/** Notification emitted on the server thread after successful login. */
public final class VoidAuthLoginEvent extends PlayerEvent {
    private static final HandlerList HANDLERS = new HandlerList();

    public VoidAuthLoginEvent(Player player) { super(player); }
    public UUID getAccountUuid() { return getPlayer().getUniqueId(); }
    @Override public HandlerList getHandlers() { return HANDLERS; }
    public static HandlerList getHandlerList() { return HANDLERS; }
}
