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
                VoidAuthChat.send(player, titled(messages, "setup.welcome-title"))
                VoidAuthChat.send(player, colored(messages, "setup.welcome", NamedTextColor.YELLOW))
                player.sendMessage(heading(messages, "setup.welcome-permission"))
                player.sendMessage(heading(messages, "setup.welcome-login"))
                VoidAuthChat.send(player, described(messages, "setup.method-chat-desc", NamedTextColor.GREEN))
                if (showFormMethod) {
                    VoidAuthChat.send(player, described(messages, "setup.method-form-desc", NamedTextColor.GOLD))
                }
                player.sendMessage(heading(messages, "setup.welcome-identity"))
                VoidAuthChat.send(player, described(messages, "setup.mode-auto", NamedTextColor.GREEN))
                VoidAuthChat.send(player, described(messages, "setup.mode-offline", NamedTextColor.YELLOW))
                VoidAuthChat.send(player, described(messages, "setup.mode-online", NamedTextColor.BLUE))
                VoidAuthChat.send(player, described(messages, "setup.mode-online-only", NamedTextColor.LIGHT_PURPLE))
                VoidAuthChat.send(player, described(messages, "setup.mode-proxy", NamedTextColor.GRAY))
                player.sendMessage(heading(messages, "setup.welcome-language"))
                player.sendMessage(heading(messages, "setup.welcome-name"))
                VoidAuthChat.send(player, Component.empty())
                VoidAuthChat.send(player, button(messages.get("setup.button-start"), "start", messages))
            }
            Step.SERVER_NAME -> {
                VoidAuthChat.send(player, titled(messages, "setup.server-name-prompt"))
                VoidAuthChat.send(player, colored(messages, "setup.button-type-name", NamedTextColor.YELLOW)
                    .decoration(TextDecoration.BOLD, true))
            }
            Step.LANGUAGE -> {
                VoidAuthChat.send(player, titled(messages, "setup.language-prompt"))
                VoidAuthChat.send(player, Component.empty())
                VoidAuthI18n.LANGUAGES.chunked(4).forEach { languages ->
                    VoidAuthChat.send(player, row(languages.map { button(it, it, messages) }))
                }
            }
            Step.AUTH_MODE -> {
                VoidAuthChat.send(player, titled(messages, "setup.auth-mode-prompt"))
                VoidAuthChat.send(player, described(messages, "setup.mode-auto", NamedTextColor.GREEN))
                VoidAuthChat.send(player, described(messages, "setup.mode-offline", NamedTextColor.YELLOW))
                VoidAuthChat.send(player, described(messages, "setup.mode-online", NamedTextColor.BLUE))
                VoidAuthChat.send(player, described(messages, "setup.mode-online-only", NamedTextColor.LIGHT_PURPLE))
                VoidAuthChat.send(player, described(messages, "setup.mode-proxy", NamedTextColor.GRAY))
                VoidAuthChat.send(player, Component.empty())
                listOf("AUTO", "OFFLINE_ONLY", "ONLINE", "ONLINE_ONLY", "PROXY")
                    .forEach { VoidAuthChat.send(player, button(it, it, messages)) }
            }
            Step.AUTH_METHOD -> {
                VoidAuthChat.send(player, titled(messages, "setup.auth-method-prompt"))
                VoidAuthChat.send(player, described(messages, "setup.method-chat-desc", NamedTextColor.GREEN))
                VoidAuthChat.send(player, described(messages, "setup.method-form-desc", NamedTextColor.GOLD))
                VoidAuthChat.send(player, Component.empty())
                VoidAuthChat.send(player, button(messages.get("setup.option-chat"), "chat", messages))
                VoidAuthChat.send(player, button(messages.get("setup.option-form"), "form", messages))
            }
            Step.COMPLETED -> VoidAuthChat.send(player, titled(messages, "setup.completed"))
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
            VoidAuthChat.send(player, Component.empty())
            VoidAuthChat.send(player, cancel)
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
