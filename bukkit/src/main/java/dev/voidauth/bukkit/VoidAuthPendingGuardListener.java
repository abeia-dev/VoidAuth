/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 * Porção derivada do OpeNLogin (MIT), veja licenses/openlogin-MIT.txt
 */

/*
 * The MIT License (MIT)
 *
 * Copyright © 2020 - 2026 - OpenLogin Contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

package dev.voidauth.bukkit;

import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.SignChangeEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.PlayerBedEnterEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerEditBookEvent;
import org.bukkit.event.player.PlayerFishEvent;
import org.bukkit.event.player.PlayerItemConsumeEvent;
import org.bukkit.event.player.PlayerItemHeldEvent;
import org.bukkit.event.player.PlayerShearEntityEvent;

/**
 * Guards interactions and commands that must stay unavailable until a player completes login.
 *
 * <p>Every handler consults the supplied {@code pending} predicate and only cancels the event when
 * it returns {@code true} for the acting player, so authenticated players are never affected.</p>
 */
public final class VoidAuthPendingGuardListener implements Listener {

    private static final String COMMAND_NAMESPACE = "voidauth";

    /** Commands that remain usable while authentication is still pending. */
    private static final Set<String> ALLOWED_COMMANDS = Set.of(
            "login", "log", "entrar", "l",
            "register", "reg", "registrar",
            "changepassword", "changepass", "mudarsenha",
            "unregister", "unreg",
            "2fa", "recovery");

    private final Predicate<Player> pending;

    public VoidAuthPendingGuardListener(Predicate<Player> pending) {
        this.pending = Objects.requireNonNull(pending, "pending");
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerCommandPreprocess(PlayerCommandPreprocessEvent event) {
        Player player = event.getPlayer();
        if (pending.test(player) && !isAllowedCommand(event.getMessage())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInventoryOpen(InventoryOpenEvent event) {
        if (event.getPlayer() instanceof Player player && pending.test(player)) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onSignChange(SignChangeEvent event) {
        if (pending.test(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerEditBook(PlayerEditBookEvent event) {
        if (pending.test(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerItemConsume(PlayerItemConsumeEvent event) {
        if (pending.test(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerItemHeld(PlayerItemHeldEvent event) {
        if (pending.test(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerBedEnter(PlayerBedEnterEvent event) {
        if (pending.test(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerShearEntity(PlayerShearEntityEvent event) {
        if (pending.test(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerFish(PlayerFishEvent event) {
        if (pending.test(event.getPlayer())) {
            event.setCancelled(true);
        }
    }

    /**
     * Extracts the command label from a preprocess message and checks it against the authentication
     * allow-list.
     *
     * <p>A leading slash and surrounding whitespace are ignored. A {@code voidauth:} namespace is
     * stripped so {@code /voidauth:login} is treated as {@code /login}; commands in any other
     * namespace are not authentication commands and are therefore denied. Only the label is
     * inspected, so arguments may follow freely.</p>
     */
    static boolean isAllowedCommand(String message) {
        if (message == null) return false;
        int length = message.length();
        int start = 0;
        while (start < length
                && (message.charAt(start) == '/' || Character.isWhitespace(message.charAt(start)))) {
            start++;
        }
        if (start >= length) return false;
        int end = start;
        while (end < length && !Character.isWhitespace(message.charAt(end))) {
            end++;
        }
        String label = message.substring(start, end).toLowerCase(Locale.ROOT);
        int separator = label.indexOf(':');
        if (separator >= 0) {
            if (!label.substring(0, separator).equals(COMMAND_NAMESPACE)) return false;
            label = label.substring(separator + 1);
        }
        return !label.isEmpty() && ALLOWED_COMMANDS.contains(label);
    }
}
