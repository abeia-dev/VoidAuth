/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.fabric;

import dev.voidauth.core.VoidAuthI18n;
import java.util.List;
import java.util.Optional;
import net.minecraft.core.Holder;
import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.common.ClientboundShowDialogPacket;
import net.minecraft.resources.Identifier;
import net.minecraft.server.dialog.ActionButton;
import net.minecraft.server.dialog.CommonButtonData;
import net.minecraft.server.dialog.CommonDialogData;
import net.minecraft.server.dialog.ConfirmationDialog;
import net.minecraft.server.dialog.Dialog;
import net.minecraft.server.dialog.DialogAction;
import net.minecraft.server.dialog.Input;
import net.minecraft.server.dialog.MultiActionDialog;
import net.minecraft.server.dialog.action.CustomAll;
import net.minecraft.server.dialog.body.DialogBody;
import net.minecraft.server.dialog.body.PlainMessage;
import net.minecraft.server.dialog.input.TextInput;

/** Localized vanilla configuration-phase forms for Fabric 26.3. */
final class VoidAuthFabricPreJoinDialog {
    static final Identifier LOGIN = Identifier.fromNamespaceAndPath("voidauth", "prejoin_login");
    static final Identifier REGISTER = Identifier.fromNamespaceAndPath("voidauth", "prejoin_register");
    static final Identifier RECOVERY = Identifier.fromNamespaceAndPath("voidauth", "prejoin_recovery");
    static final Identifier RECOVERY_SUBMIT = Identifier.fromNamespaceAndPath("voidauth", "prejoin_recovery_submit");
    static final Identifier BACK = Identifier.fromNamespaceAndPath("voidauth", "prejoin_back");
    static final Identifier DISCONNECT = Identifier.fromNamespaceAndPath("voidauth", "prejoin_disconnect");
    static final String PASSWORD = "password";
    static final String CONFIRMATION = "confirmation";
    static final String CODE = "code";
    static final String NEW_PASSWORD = "new_password";

    private VoidAuthFabricPreJoinDialog() { }

    static ClientboundShowDialogPacket packet(boolean registered, boolean recoveryAvailable,
            VoidAuthI18n messages) {
        return packet(registered, null, 0, recoveryAvailable, messages);
    }

    static ClientboundShowDialogPacket error(boolean registered, String error, VoidAuthI18n messages) {
        return packet(registered, error, 0xFF5555, false, messages);
    }

    static ClientboundShowDialogPacket success(String message, VoidAuthI18n messages) {
        return packet(true, message, 0x55FF55, true, messages);
    }

    static ClientboundShowDialogPacket recovery(String error, VoidAuthI18n messages) {
        var inputs = List.of(input(CODE, messages.get("dialog-code-label"), 6),
                input(NEW_PASSWORD, messages.get("dialog-new-password-label"), 128),
                input(CONFIRMATION, messages.get("dialog-confirmation-label"), 128));
        var common = common(messages.get("dialog-recovery-title"), inputs, body(messages, error, 0xFF5555));
        var submit = button(messages.get("dialog-recovery-button"), RECOVERY_SUBMIT);
        var back = button(messages.get("dialog-back-button"), BACK);
        var disconnect = button(messages.get("dialog-disconnect-button"), DISCONNECT);
        Dialog dialog = new MultiActionDialog(common, List.of(submit, back), Optional.of(disconnect), 1);
        return new ClientboundShowDialogPacket(Holder.direct(dialog));
    }

    private static ClientboundShowDialogPacket packet(boolean registered, String message, int color,
            boolean recoveryAvailable, VoidAuthI18n messages) {
        var inputs = registered ? List.of(input(PASSWORD, messages.get("dialog-password-label"), 128))
                : List.of(input(PASSWORD, messages.get("dialog-password-label"), 128),
                        input(CONFIRMATION, messages.get("dialog-confirmation-label"), 128));
        var common = common(messages.get(registered ? "dialog-login-title" : "dialog-register-title"),
                inputs, body(messages, message, color));
        var submit = button(messages.get(registered ? "dialog-login-button" : "dialog-register-button"),
                registered ? LOGIN : REGISTER);
        var disconnect = button(messages.get("dialog-disconnect-button"), DISCONNECT);
        Dialog dialog = recoveryAvailable
                ? new MultiActionDialog(common, List.of(submit,
                        button(messages.get("dialog-recovery-button"), RECOVERY)), Optional.of(disconnect), 1)
                : new ConfirmationDialog(common, submit, disconnect);
        return new ClientboundShowDialogPacket(Holder.direct(dialog));
    }

    private static CommonDialogData common(String title, List<Input> inputs, List<DialogBody> body) {
        return new CommonDialogData(Component.literal(title), Optional.empty(), false, false,
                DialogAction.CLOSE, body, inputs);
    }

    private static List<DialogBody> body(VoidAuthI18n messages, String message, int color) {
        var body = new java.util.ArrayList<DialogBody>();
        body.add(new PlainMessage(Component.literal(messages.get("dialog-warning")), 250));
        if (message != null) body.add(new PlainMessage(Component.literal(message).withColor(color), 250));
        return body;
    }

    private static ActionButton button(String label, Identifier action) {
        return new ActionButton(new CommonButtonData(Component.literal(label), 150),
                Optional.of(new CustomAll(action, Optional.empty())));
    }

    private static Input input(String key, String label, int maximum) {
        return new Input(key, new TextInput(250, Component.literal(label), true, "", maximum, Optional.empty()));
    }
}
