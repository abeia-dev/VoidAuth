package dev.voidauth.bukkit

import dev.voidauth.core.VoidAuthI18n
import dev.voidauth.core.VoidAuthSetupWizard.Step
import net.kyori.adventure.text.Component
import net.kyori.adventure.text.JoinConfiguration
import net.kyori.adventure.text.event.ClickEvent
import net.kyori.adventure.text.event.HoverEvent
import net.kyori.adventure.text.format.NamedTextColor
import net.kyori.adventure.text.format.TextDecoration
import org.bukkit.entity.Player

internal object VoidAuthSetupButtons {
    @JvmStatic
    fun show(player: Player, step: Step, messages: VoidAuthMessages, showFormMethod: Boolean = true) {
        when (step) {
            Step.WELCOME -> {
                player.sendMessage(titled(messages, "setup.welcome-title"))
                player.sendMessage(colored(messages, "setup.welcome", NamedTextColor.YELLOW))
                player.sendMessage(heading(messages, "setup.welcome-permission"))
                player.sendMessage(heading(messages, "setup.welcome-login"))
                player.sendMessage(described(messages, "setup.method-chat-desc", NamedTextColor.GREEN))
                if (showFormMethod) {
                    player.sendMessage(described(messages, "setup.method-form-desc", NamedTextColor.GOLD))
                }
                player.sendMessage(heading(messages, "setup.welcome-identity"))
                player.sendMessage(described(messages, "setup.mode-auto", NamedTextColor.GREEN))
                player.sendMessage(described(messages, "setup.mode-offline", NamedTextColor.YELLOW))
                player.sendMessage(described(messages, "setup.mode-online", NamedTextColor.BLUE))
                player.sendMessage(described(messages, "setup.mode-online-only", NamedTextColor.LIGHT_PURPLE))
                player.sendMessage(described(messages, "setup.mode-proxy", NamedTextColor.GRAY))
                player.sendMessage(heading(messages, "setup.welcome-language"))
                player.sendMessage(heading(messages, "setup.welcome-name"))
                player.sendMessage(Component.empty())
                player.sendMessage(button(messages.get("setup.button-start"), "start", messages))
            }
            Step.SERVER_NAME -> {
                player.sendMessage(titled(messages, "setup.server-name-prompt"))
                player.sendMessage(colored(messages, "setup.button-type-name", NamedTextColor.YELLOW)
                    .decoration(TextDecoration.BOLD, true))
            }
            Step.LANGUAGE -> {
                player.sendMessage(titled(messages, "setup.language-prompt"))
                player.sendMessage(Component.empty())
                VoidAuthI18n.LANGUAGES.chunked(4).forEach { languages ->
                    player.sendMessage(row(languages.map { button(it, it, messages) }))
                }
            }
            Step.AUTH_MODE -> {
                player.sendMessage(titled(messages, "setup.auth-mode-prompt"))
                player.sendMessage(described(messages, "setup.mode-auto", NamedTextColor.GREEN))
                player.sendMessage(described(messages, "setup.mode-offline", NamedTextColor.YELLOW))
                player.sendMessage(described(messages, "setup.mode-online", NamedTextColor.BLUE))
                player.sendMessage(described(messages, "setup.mode-online-only", NamedTextColor.LIGHT_PURPLE))
                player.sendMessage(described(messages, "setup.mode-proxy", NamedTextColor.GRAY))
                player.sendMessage(Component.empty())
                listOf("AUTO", "OFFLINE_ONLY", "ONLINE", "ONLINE_ONLY", "PROXY")
                    .forEach { player.sendMessage(button(it, it, messages)) }
            }
            Step.AUTH_METHOD -> {
                player.sendMessage(titled(messages, "setup.auth-method-prompt"))
                player.sendMessage(described(messages, "setup.method-chat-desc", NamedTextColor.GREEN))
                player.sendMessage(described(messages, "setup.method-form-desc", NamedTextColor.GOLD))
                player.sendMessage(Component.empty())
                player.sendMessage(button(messages.get("setup.option-chat"), "chat", messages))
                player.sendMessage(button(messages.get("setup.option-form"), "form", messages))
            }
            Step.COMPLETED -> player.sendMessage(titled(messages, "setup.completed"))
        }
        if (step != Step.COMPLETED) {
            val cancelLabel = messages.get("setup.button-cancel")
            val cancel = Component.text("▶ [ $cancelLabel ]", NamedTextColor.RED)
                .decoration(TextDecoration.BOLD, true)
                .decoration(TextDecoration.UNDERLINED, true)
                .clickEvent(ClickEvent.runCommand("/voidauth setup cancel"))
                .hoverEvent(HoverEvent.showText(
                    Component.text("${messages.get("setup.button-hover")}: $cancelLabel", NamedTextColor.RED)
                        .decoration(TextDecoration.UNDERLINED, true)))
            player.sendMessage(Component.empty())
            player.sendMessage(cancel)
        }
    }

    private fun titled(messages: VoidAuthMessages, key: String): Component =
        messages.component(key).colorIfAbsent(NamedTextColor.WHITE).decoration(TextDecoration.BOLD, true)

    private fun heading(messages: VoidAuthMessages, key: String): Component =
        messages.component(key).colorIfAbsent(NamedTextColor.WHITE).decoration(TextDecoration.BOLD, true)

    private fun colored(messages: VoidAuthMessages, key: String, color: NamedTextColor): Component =
        messages.component(key).colorIfAbsent(color)

    private fun described(messages: VoidAuthMessages, key: String, accent: NamedTextColor): Component {
        val text = messages.get(key)
        val split = text.indexOf(' ')
        if (split <= 0) return Component.text(text, accent)
        return Component.text(text.substring(0, split), accent).decoration(TextDecoration.BOLD, true)
            .append(Component.text(text.substring(split), NamedTextColor.YELLOW))
    }

    /**
     * A wizard choice. Deliberately unlike the explanatory text around it: aqua, bold and
     * underlined, wrapped in brackets on its own line (or its own cell in a language row), so
     * it can never be mistaken for a description. The hover spells out that it is clickable.
     */
    private fun button(label: String, value: String, messages: VoidAuthMessages): Component =
        Component.text("▶ [ $label ]", NamedTextColor.AQUA)
            .decoration(TextDecoration.BOLD, true)
            .decoration(TextDecoration.UNDERLINED, true)
            .clickEvent(ClickEvent.runCommand("/voidauth setup choose $value"))
            .hoverEvent(HoverEvent.showText(
                Component.text("${messages.get("setup.button-hover")}: $label", NamedTextColor.GOLD)
                    .decoration(TextDecoration.UNDERLINED, true)))

    private fun row(buttons: List<Component>): Component =
        Component.join(JoinConfiguration.separator(Component.space()), buttons)
}
