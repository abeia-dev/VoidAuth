package dev.voidauth.bukkit;

import dev.voidauth.core.VoidAuthI18n;
import dev.voidauth.core.VoidAuthMessageResolver;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import net.kyori.adventure.key.Key;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextColor;
import net.kyori.adventure.text.format.TextDecoration;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;
import org.bukkit.plugin.java.JavaPlugin;
import org.jspecify.annotations.NonNull;

/** Bukkit message snapshot with legacy color support, replaced only after full validation. */
final class VoidAuthMessages {
    private static final Pattern LEGACY_COLOR = Pattern.compile("&([0-9a-fk-orx])", Pattern.CASE_INSENSITIVE);
    private static final LegacyComponentSerializer LEGACY = LegacyComponentSerializer.legacySection();
    private final VoidAuthI18n messages;

    private VoidAuthMessages(VoidAuthI18n messages) { this.messages = messages; }

    static VoidAuthMessages load(JavaPlugin plugin) throws Exception {
        return new VoidAuthMessages(VoidAuthI18n.load(plugin.getDataFolder().toPath()));
    }

    String language() { return messages.language(); }

    /** Server display name configured in config.yml ({@code server-name}). */
    String serverName() { return messages.serverName(); }

    /**
     * Resolver for the console and administrative lines, backed by the same bundle snapshot as
     * the player messages. The updater and the help use it so the console speaks the language
     * configured in {@code config.yml} instead of always English.
     */
    VoidAuthMessageResolver console() {
        return VoidAuthMessageResolver.from(messages);
    }

    @NonNull String get(String key) {
        return applyLegacyPrefix(raw(key));
    }

    /**
     * Plain variant without the legacy prefix codes, for log/console lines where section-sign
     * codes would print literally. Chat prefixes keep the styled {@link #get(String)} form.
     */
    @NonNull String getPlain(String key) {
        return raw(key);
    }

    @NonNull String get(String key, String playerName) {
        return Objects.requireNonNull(get(key).replace("{player}", Objects.requireNonNull(playerName)));
    }

    @NonNull String get(String key, Map<String, String> placeholders) {
        return applyLegacyPrefix(convert(messages.get(key, placeholders)));
    }

    @NonNull Component component(String key) {
        return componentFrom(raw(key));
    }

    @NonNull Component component(String key, String playerName) {
        return componentFrom(Objects.requireNonNull(raw(key)
                .replace("{player}", Objects.requireNonNull(playerName))));
    }

    @NonNull Component component(String key, Map<String, String> placeholders) {
        return componentFrom(convert(messages.get(key, placeholders)));
    }

    private @NonNull String raw(String key) {
        return convert(messages.get(key));
    }

    private static @NonNull String convert(String text) {
        return Objects.requireNonNull(LEGACY_COLOR.matcher(text)
                .replaceAll(match -> "\u00a7" + match.group(1).toLowerCase(Locale.ROOT)));
    }

    /**
     * Builds the chat component for an already-resolved (legacy-coded) line, rendering the
     * leading {@code "<server-name> » "} prefix with the configured prefix style
     * ({@code mensagens.prefixo-fonte/cor/negrito} in config.yml). The raised {@code »}
     * separator stays in the default font (plain white) so its glyph always renders.
     */
    private @NonNull Component componentFrom(String text) {
        String name = messages.serverName();
        if (text.startsWith(name + " » ")) {
            Component rest = LEGACY.deserialize(text.substring(name.length()));
            return styledPrefix(name).append(rest);
        }
        return LEGACY.deserialize(text);
    }

    /**
     * Prefixes an already-resolved plain line (update results and similar admin output that
     * carries no server-name prefix of its own) with the styled chat prefix.
     */
    @NonNull Component prefixedLine(String plainLine) {
        return styledPrefix(messages.serverName())
                .append(Component.text(" » " + Objects.requireNonNull(plainLine)));
    }

    private @NonNull Component styledPrefix(String name) {
        Component prefix = Component.text(name)
                .color(parseColor(messages.prefixColor()));
        if (messages.prefixBold()) prefix = prefix.decoration(TextDecoration.BOLD, true);
        String font = messages.prefixFont();
        if (font != null && !font.isBlank()) {
            try {
                prefix = prefix.font(Key.key(font.trim()));
            } catch (IllegalArgumentException ignored) {
                // Invalid font key in config: fall back to the game default font.
            }
        }
        return prefix;
    }

    /**
     * Legacy-coded variant of the prefix style for plain-string sends (chat lines sent as
     * strings and kick screens): injects the configured color (and bold) codes around the
     * server name so the prefix still stands out; the custom font needs Adventure components.
     */
    private @NonNull String applyLegacyPrefix(String text) {
        String name = messages.serverName();
        if (!text.startsWith(name + " » ")) return text;
        StringBuilder codes = new StringBuilder(legacyColorCode(messages.prefixColor()));
        if (messages.prefixBold()) codes.append('\u00a7').append('l');
        return codes.append(name).append('\u00a7').append('r')
                .append(text, name.length(), text.length()).toString();
    }

    private static @NonNull TextColor parseColor(String configured) {
        String value = configured == null ? "" : configured.trim().toLowerCase(Locale.ROOT);
        if (value.startsWith("#") && value.length() == 7) {
            try {
                return TextColor.color(Integer.parseInt(value.substring(1), 16));
            } catch (NumberFormatException ignored) {
                return NamedTextColor.WHITE;
            }
        }
        return switch (value) {
            case "black" -> NamedTextColor.BLACK;
            case "dark_blue" -> NamedTextColor.DARK_BLUE;
            case "dark_green" -> NamedTextColor.DARK_GREEN;
            case "dark_aqua" -> NamedTextColor.DARK_AQUA;
            case "dark_red" -> NamedTextColor.DARK_RED;
            case "dark_purple" -> NamedTextColor.DARK_PURPLE;
            case "gold" -> NamedTextColor.GOLD;
            case "gray" -> NamedTextColor.GRAY;
            case "dark_gray" -> NamedTextColor.DARK_GRAY;
            case "blue" -> NamedTextColor.BLUE;
            case "green" -> NamedTextColor.GREEN;
            case "aqua" -> NamedTextColor.AQUA;
            case "red" -> NamedTextColor.RED;
            case "light_purple" -> NamedTextColor.LIGHT_PURPLE;
            case "yellow" -> NamedTextColor.YELLOW;
            default -> NamedTextColor.WHITE;
        };
    }

    private static @NonNull String legacyColorCode(String configured) {
        String value = configured == null ? "" : configured.trim().toLowerCase(Locale.ROOT);
        if (value.startsWith("#") && value.length() == 7) {
            try {
                Integer.parseInt(value.substring(1), 16);
                StringBuilder codes = new StringBuilder("\u00a7x");
                for (int i = 1; i < value.length(); i++) {
                    codes.append('\u00a7').append(value.charAt(i));
                }
                return codes.toString();
            } catch (NumberFormatException ignored) {
                return "\u00a7f";
            }
        }
        char code = switch (value) {
            case "black" -> '0';
            case "dark_blue" -> '1';
            case "dark_green" -> '2';
            case "dark_aqua" -> '3';
            case "dark_red" -> '4';
            case "dark_purple" -> '5';
            case "gold" -> '6';
            case "gray" -> '7';
            case "dark_gray" -> '8';
            case "blue" -> '9';
            case "green" -> 'a';
            case "aqua" -> 'b';
            case "red" -> 'c';
            case "light_purple" -> 'd';
            case "yellow" -> 'e';
            default -> 'f';
        };
        return "\u00a7" + code;
    }
}
