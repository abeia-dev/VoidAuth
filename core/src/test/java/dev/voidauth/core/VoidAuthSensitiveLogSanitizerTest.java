package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

final class VoidAuthSensitiveLogSanitizerTest {

    @Test void masksLoginPasswordAndKeepsConsolePrefix() {
        String line = "[08:15:30 INFO]: Player issued server command: /login hunter2";
        assertEquals("[08:15:30 INFO]: Player issued server command: /login ***",
                VoidAuthSensitiveLogSanitizer.sanitize(line));
    }

    @Test void masksLoginAliases() {
        assertEquals("/log ***", VoidAuthSensitiveLogSanitizer.sanitize("/log hunter2"));
        assertEquals("/entrar ***", VoidAuthSensitiveLogSanitizer.sanitize("/entrar hunter2"));
        assertEquals("/LOGIN ***", VoidAuthSensitiveLogSanitizer.sanitize("/LOGIN hunter2"));
    }

    @Test void masksRegisterPasswordAndConfirmation() {
        assertEquals("/register *** ***",
                VoidAuthSensitiveLogSanitizer.sanitize("/register pass123 pass123"));
        assertEquals("/reg *** ***", VoidAuthSensitiveLogSanitizer.sanitize("/reg pass123 pass123"));
        assertEquals("/registrar *** ***", VoidAuthSensitiveLogSanitizer.sanitize("/registrar pass123 pass123"));
    }

    @Test void masksChangePasswordAliases() {
        assertEquals("/changepassword *** *** ***",
                VoidAuthSensitiveLogSanitizer.sanitize("/changepassword old new new"));
        assertEquals("/changepass *** *** ***",
                VoidAuthSensitiveLogSanitizer.sanitize("/changepass old new new"));
        assertEquals("/mudarsenha *** *** ***",
                VoidAuthSensitiveLogSanitizer.sanitize("/mudarsenha old new new"));
    }

    @Test void masksUnregisterPassword() {
        assertEquals("/unregister *** ***",
                VoidAuthSensitiveLogSanitizer.sanitize("/unregister pass123 pass123"));
    }

    @Test void masks2faRecoveryCodeAndNewPasswords() {
        assertEquals("/2fa recover *** *** ***",
                VoidAuthSensitiveLogSanitizer.sanitize("/2fa recover 123456 newpass newpass"));
        assertEquals("/recovery *** *** *** ***",
                VoidAuthSensitiveLogSanitizer.sanitize("/recovery recover 123456 newpass newpass"));
        assertEquals("/voidauth:recovery *** *** ***",
                VoidAuthSensitiveLogSanitizer.sanitize("/voidauth:recovery 123456 /newpass /newpass"));
        assertEquals("/2fa confirm ***",
                VoidAuthSensitiveLogSanitizer.sanitize("/2fa confirm 123456"));
    }

    @Test void masksAdminRegisterAndChangepassButKeepsPlayerName() {
        String line = "Player issued server command: /voidauth register Steve s3cret!";
        String sanitized = VoidAuthSensitiveLogSanitizer.sanitize(line);
        assertEquals("Player issued server command: /voidauth register Steve ***", sanitized);
        assertFalse(sanitized.contains("s3cret!"));

        assertEquals("/voidauth changepass Steve ***",
                VoidAuthSensitiveLogSanitizer.sanitize("/voidauth changepass Steve s3cret!"));
    }

    @Test void masksQuotedArgumentsWithoutExposingSecret() {
        String sanitized = VoidAuthSensitiveLogSanitizer.sanitize("/login \"my secret pass\"");
        assertEquals("/login \"***\"", sanitized);
        assertFalse(sanitized.contains("my secret pass"));

        assertEquals("/register '***' \"***\"",
                VoidAuthSensitiveLogSanitizer.sanitize("/register 'p q' \"p q\""));
        assertEquals("/voidauth register \"Steve\" \"p w\"".replace("\"p w\"", "\"***\""),
                VoidAuthSensitiveLogSanitizer.sanitize("/voidauth register \"Steve\" \"p w\""));
    }

    @Test void preservesVoidauthNamespaceOnPlayerCommands() {
        assertEquals("[08:15:30 INFO] [voidauth]: Player issued server command: /login ***",
                VoidAuthSensitiveLogSanitizer.sanitize(
                        "[08:15:30 INFO] [voidauth]: Player issued server command: /login hunter2"));
        assertEquals("/voidauth:login ***",
                VoidAuthSensitiveLogSanitizer.sanitize("/voidauth:login hunter2"));
    }

    @Test void leavesCommandsWithoutPasswordUntouched() {
        assertEquals("/logout", VoidAuthSensitiveLogSanitizer.sanitize("/logout"));
        assertEquals("/premium", VoidAuthSensitiveLogSanitizer.sanitize("/premium"));
        assertEquals("/2fa setup", VoidAuthSensitiveLogSanitizer.sanitize("/2fa setup"));
        assertEquals("/voidauth status", VoidAuthSensitiveLogSanitizer.sanitize("/voidauth status"));
        assertEquals("/voidauth reload", VoidAuthSensitiveLogSanitizer.sanitize("/voidauth reload"));
        assertEquals("/voidauth unregister Steve",
                VoidAuthSensitiveLogSanitizer.sanitize("/voidauth unregister Steve"));
        assertEquals("/voidauth delete Steve", VoidAuthSensitiveLogSanitizer.sanitize("/voidauth delete Steve"));
        assertEquals("/voidauth forcelogin Steve",
                VoidAuthSensitiveLogSanitizer.sanitize("/voidauth forcelogin Steve"));
        assertEquals("/login", VoidAuthSensitiveLogSanitizer.sanitize("/login"));
    }

    @Test void leavesCommonMessagesUntouched() {
        assertEquals("[08:15:30 INFO]: Steve joined the game",
                VoidAuthSensitiveLogSanitizer.sanitize("[08:15:30 INFO]: Steve joined the game"));
        assertEquals("[08:15:31 INFO]: Steve left the game",
                VoidAuthSensitiveLogSanitizer.sanitize("[08:15:31 INFO]: Steve left the game"));
        assertEquals("[chat] <Steve> hello everyone",
                VoidAuthSensitiveLogSanitizer.sanitize("[chat] <Steve> hello everyone"));
        assertEquals("See https://example.com/login for documentation",
                VoidAuthSensitiveLogSanitizer.sanitize("See https://example.com/login for documentation"));
        assertEquals("Player issued server command: /help",
                VoidAuthSensitiveLogSanitizer.sanitize("Player issued server command: /help"));
    }

    @Test void masksEverySecretWhenLineHasMultipleCommands() {
        assertEquals("issued server command: /login *** /register *** ***",
                VoidAuthSensitiveLogSanitizer.sanitize("issued server command: /login a /register b c"));
    }

    @Test void leavesHelpLinesWithPasswordPlaceholdersUntouched() {
        // The log filter denies any line the sanitizer would change, so masking the
        // literal <password> placeholder made register/changepass help vanish in console.
        assertEquals("/voidauth register <player> <password> - cria uma conta (somente console)",
                VoidAuthSensitiveLogSanitizer.sanitize(
                        "/voidauth register <player> <password> - cria uma conta (somente console)"));
        assertEquals("/voidauth changepass <player> <password> - define a senha de uma conta",
                VoidAuthSensitiveLogSanitizer.sanitize(
                        "/voidauth changepass <player> <password> - define a senha de uma conta"));
        assertEquals("/register <password> <password>",
                VoidAuthSensitiveLogSanitizer.sanitize("/register <password> <password>"));
    }

    @Test void handlesNullAndEmptyInput() {
        assertNull(VoidAuthSensitiveLogSanitizer.sanitize(null));
        assertEquals("", VoidAuthSensitiveLogSanitizer.sanitize(""));
    }
}
