/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.bukkit;

import dev.voidauth.core.VoidAuthI18n;
import org.bukkit.ChatColor;
import org.bukkit.plugin.java.JavaPlugin;

/** Bukkit message snapshot with legacy color support, replaced only after full validation. */
final class VoidAuthMessages {
    private final VoidAuthI18n messages;

    private VoidAuthMessages(VoidAuthI18n messages) { this.messages = messages; }

    static VoidAuthMessages load(JavaPlugin plugin) throws Exception {
        return new VoidAuthMessages(VoidAuthI18n.load(plugin.getDataFolder().toPath()));
    }

    String language() { return messages.language(); }

    String get(String key) {
        return ChatColor.translateAlternateColorCodes('&', messages.get(key));
    }

    String get(String key, String playerName) {
        return get(key).replace("{player}", java.util.Objects.requireNonNull(playerName));
    }
}
