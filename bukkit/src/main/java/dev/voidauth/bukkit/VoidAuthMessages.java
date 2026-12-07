package dev.voidauth.bukkit;

import dev.voidauth.core.VoidAuthI18n;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;
import org.bukkit.plugin.java.JavaPlugin;
import org.jspecify.annotations.NonNull;

/** Bukkit message snapshot with legacy color support, replaced only after full validation. */
final class VoidAuthMessages {
    private static final Pattern LEGACY_COLOR = Pattern.compile("&([0-9a-fk-orx])", Pattern.CASE_INSENSITIVE);
    private final VoidAuthI18n messages;

    private VoidAuthMessages(VoidAuthI18n messages) { this.messages = messages; }

    static VoidAuthMessages load(JavaPlugin plugin) throws Exception {
        return new VoidAuthMessages(VoidAuthI18n.load(plugin.getDataFolder().toPath()));
    }

    String language() { return messages.language(); }

    @NonNull String get(String key) {
        return Objects.requireNonNull(LEGACY_COLOR.matcher(messages.get(key))
                .replaceAll(match -> "\u00a7" + match.group(1).toLowerCase(Locale.ROOT)));
    }

    @NonNull String get(String key, String playerName) {
        return Objects.requireNonNull(get(key).replace("{player}", Objects.requireNonNull(playerName)));
    }

    @NonNull Component component(String key) {
        return LegacyComponentSerializer.legacySection().deserialize(get(key));
    }
}
