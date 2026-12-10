package dev.voidauth.bukkit

import dev.voidauth.core.VoidAuthI18n
import dev.voidauth.core.VoidAuthSetupWizard.Step
import net.kyori.adventure.text.Component
import net.kyori.adventure.text.JoinConfiguration
import net.kyori.adventure.text.event.ClickEvent
import net.kyori.adventure.text.format.NamedTextColor
import org.bukkit.entity.Player

internal object VoidAuthSetupButtons {
    @JvmStatic
    fun show(player: Player, step: Step, messages: VoidAuthMessages) {
        val prompt = when (step) {
            Step.WELCOME -> "setup.welcome"
            Step.SERVER_NAME -> "setup.server-name-prompt"
            Step.LANGUAGE -> "setup.language-prompt"
            Step.AUTH_MODE -> "setup.auth-mode-prompt"
            Step.AUTH_METHOD -> "setup.auth-method-prompt"
            Step.COMPLETED -> "setup.completed"
        }
        player.sendMessage(messages.component(prompt))
        when (step) {
            Step.WELCOME -> player.sendMessage(button(messages.get("setup.button-start"), "start"))
            Step.LANGUAGE -> VoidAuthI18n.LANGUAGES.chunked(5).forEach { languages ->
                player.sendMessage(row(languages.map { button(it, it) }))
            }
            Step.AUTH_MODE -> player.sendMessage(row(listOf("AUTO", "OFFLINE_ONLY", "ONLINE", "PROXY")
                .map { button(it, it) }))
            Step.AUTH_METHOD -> player.sendMessage(row(listOf(
                button(messages.get("setup.option-form"), "form"),
                button(messages.get("setup.option-chat"), "chat")
            )))
            Step.SERVER_NAME, Step.COMPLETED -> Unit
        }
        if (step != Step.COMPLETED) {
            player.sendMessage(Component.text("[${messages.get("setup.button-cancel")}]", NamedTextColor.GRAY)
                .clickEvent(ClickEvent.runCommand("/voidauth setup cancel")))
        }
    }

    private fun button(label: String, value: String): Component =
        Component.text("[$label]", NamedTextColor.AQUA)
            .clickEvent(ClickEvent.runCommand("/voidauth setup choose $value"))

    private fun row(buttons: List<Component>): Component =
        Component.join(JoinConfiguration.separator(Component.space()), buttons)
}
