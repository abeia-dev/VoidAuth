package dev.voidauth.bukkit;

import io.papermc.paper.dialog.Dialog;
import io.papermc.paper.registry.data.dialog.ActionButton;
import io.papermc.paper.registry.data.dialog.DialogBase;
import io.papermc.paper.registry.data.dialog.action.DialogAction;
import io.papermc.paper.registry.data.dialog.body.DialogBody;
import io.papermc.paper.registry.data.dialog.input.DialogInput;
import io.papermc.paper.registry.data.dialog.type.DialogType;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import net.kyori.adventure.key.Key;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

/** Localized forms shown while a Paper connection is still in its configuration phase. */
@NullMarked
final class VoidAuthPreJoinDialog {
    static final Key SUBMIT_LOGIN = Key.key("voidauth:prejoin_login");
    static final Key SUBMIT_REGISTER = Key.key("voidauth:prejoin_register");
    static final Key RECOVERY = Key.key("voidauth:prejoin_recovery");
    static final Key RECOVERY_SUBMIT = Key.key("voidauth:prejoin_recovery_submit");
    static final Key BACK = Key.key("voidauth:prejoin_back");
    static final Key DISCONNECT = Key.key("voidauth:prejoin_disconnect");
    /** Closes the form and continues authentication in chat for this connection only. */
    static final Key CLOSE = Key.key("voidauth:prejoin_close");
    static final String PASSWORD = "password";
    static final String CONFIRMATION = "confirmation";
    static final String CODE = "code";
    static final String NEW_PASSWORD = "new_password";

    private VoidAuthPreJoinDialog() { }

    static Dialog create(boolean registered, boolean recoveryAvailable, boolean canClose, VoidAuthMessages messages) {
        return create(registered, null, null, recoveryAvailable, canClose, messages);
    }

    static Dialog error(boolean registered, boolean recoveryAvailable, boolean canClose, String error,
            VoidAuthMessages messages) {
        return create(registered, error, NamedTextColor.RED, recoveryAvailable, canClose, messages);
    }

    static Dialog success(String message, VoidAuthMessages messages) {
        return create(true, message, NamedTextColor.GREEN, true, true, messages);
    }

    static Dialog recovery(@Nullable String error, VoidAuthMessages messages) {
        List<DialogInput> inputs = List.<DialogInput>of(
                text(CODE, messages.get("dialog-code-label"), 6),
                password(NEW_PASSWORD, messages.get("dialog-new-password-label")),
                password(CONFIRMATION, messages.get("dialog-confirmation-label")));
        var submit = button(messages.get("dialog-recovery-button"), RECOVERY_SUBMIT);
        var back = button(messages.get("dialog-back-button"), BACK);
        var disconnect = button(messages.get("dialog-disconnect-button"), DISCONNECT);
        return createDialog(base(messages.get("dialog-recovery-title"), Objects.requireNonNull(inputs),
                        body(messages, error, NamedTextColor.RED)),
                DialogType.multiAction(List.of(submit, back, close(messages)), disconnect, 1));
    }

    private static Dialog create(boolean registered, @Nullable String message, @Nullable NamedTextColor color,
            boolean recoveryAvailable, boolean canClose, VoidAuthMessages messages) {
        String action = messages.get(registered ? "dialog-login-button" : "dialog-register-button");
        List<DialogInput> inputs = registered
                ? List.<DialogInput>of(password(PASSWORD, messages.get("dialog-password-label")))
                : List.<DialogInput>of(password(PASSWORD, messages.get("dialog-password-label")),
                        password(CONFIRMATION, messages.get("dialog-confirmation-label")));
        var submit = button(action, registered ? SUBMIT_LOGIN : SUBMIT_REGISTER);
        var disconnect = button(messages.get("dialog-disconnect-button"), DISCONNECT);
        var actions = new ArrayList<ActionButton>();
        actions.add(submit);
        if (recoveryAvailable) actions.add(button(messages.get("dialog-recovery-button"), RECOVERY));
        if (canClose) actions.add(close(messages));
        var type = actions.size() == 1 ? DialogType.confirmation(submit, disconnect)
                : DialogType.multiAction(actions, disconnect, 1);
        return createDialog(base(messages.get(registered ? "dialog-login-title" : "dialog-register-title"),
                Objects.requireNonNull(inputs), body(messages, message, color)), type);
    }

    private static ActionButton close(VoidAuthMessages messages) {
        return button(messages.get("dialog-close-button"), CLOSE);
    }

    private static Dialog createDialog(DialogBase base, DialogType type) {
        return Dialog.create(builder -> {
            var target = builder.empty();
            if (target == null) throw new IllegalStateException("Paper did not provide a dialog builder");
            target.base(base).type(type);
        });
    }

    private static DialogBase base(String title, List<DialogInput> inputs, List<DialogBody> body) {
        return DialogBase.builder(Component.text(title))
                .canCloseWithEscape(false)
                .afterAction(DialogBase.DialogAfterAction.CLOSE)
                .body(body)
                .inputs(inputs)
                .build();
    }

    private static List<DialogBody> body(VoidAuthMessages messages, @Nullable String message,
            @Nullable NamedTextColor color) {
        var body = new ArrayList<DialogBody>();
        body.add(DialogBody.plainMessage(Component.text(messages.get("dialog-warning"))));
        if (message != null) {
            var component = color == null ? Component.text(message) : Component.text(message, color);
            body.add(DialogBody.plainMessage(component));
        }
        return body;
    }

    private static ActionButton button(String label, Key action) {
        return ActionButton.builder(Component.text(label)).action(DialogAction.customClick(action, null)).build();
    }

    private static DialogInput password(String key, String label) {
        return text(key, label, 128);
    }

    private static DialogInput text(String key, String label, int maximum) {
        return DialogInput.text(key, Component.text(label)).maxLength(maximum).width(250).build();
    }
}
