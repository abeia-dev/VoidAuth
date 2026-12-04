/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Masks passwords in logged server commands so credentials never reach the console or log files.
 * Only the secret arguments are replaced; the rest of the line (console prefixes such as
 * "Player issued server command:", logger namespaces such as "voidauth:", player names and
 * non-sensitive commands) is preserved untouched.
 */
public final class VoidAuthSensitiveLogSanitizer {

    private static final String MASK = "***";

    /** A command token at a word boundary: "/label arg1 arg2 ...". Quoted arguments stay whole. */
    private static final Pattern COMMAND = Pattern.compile(
            "(?<!\\S)/([A-Za-z0-9_.:-]+)((?:\\s+(?:\"[^\"]*\"|'[^']*'|(?!/)\\S+))*)");

    /** A single argument token inside a command's argument list. */
    private static final Pattern ARGUMENT = Pattern.compile("\"[^\"]*\"|'[^']*'|(?!/)\\S+");

    private VoidAuthSensitiveLogSanitizer() { }

    /**
     * Masks the secret arguments of authentication commands in a log line.
     *
     * @param line the raw log line
     * @return the line with secrets replaced by {@code ***}; the input itself when nothing matches
     */
    public static String sanitize(String line) {
        if (line == null || line.isEmpty()) return line;
        Matcher matcher = COMMAND.matcher(line);
        if (!matcher.find()) return line;
        StringBuilder result = new StringBuilder(line.length() + 8);
        do {
            String replacement = "/" + matcher.group(1) + maskArguments(matcher.group(1), matcher.group(2));
            matcher.appendReplacement(result, Matcher.quoteReplacement(replacement));
        } while (matcher.find());
        matcher.appendTail(result);
        return result.toString();
    }

    private static String maskArguments(String label, String args) {
        if (args.isEmpty()) return args;
        List<int[]> spans = new ArrayList<>();
        Matcher tokens = ARGUMENT.matcher(args);
        while (tokens.find()) spans.add(new int[] { tokens.start(), tokens.end() });
        if (spans.isEmpty()) return args;

        Set<Integer> secrets = secretIndexes(commandName(label), spans, args);
        if (secrets.isEmpty()) return args;

        StringBuilder masked = new StringBuilder(args.length() + 8);
        int position = 0;
        for (int index = 0; index < spans.size(); index++) {
            int[] span = spans.get(index);
            masked.append(args, position, span[0]);
            String token = args.substring(span[0], span[1]);
            masked.append(secrets.contains(index) ? maskToken(token) : token);
            position = span[1];
        }
        masked.append(args, position, args.length());
        return masked.toString();
    }

    private static String commandName(String label) {
        String name = label.toLowerCase(Locale.ROOT);
        int colon = name.lastIndexOf(':');
        return colon >= 0 ? name.substring(colon + 1) : name;
    }

    private static Set<Integer> secretIndexes(String name, List<int[]> spans, String args) {
        Set<Integer> secrets = new HashSet<>();
        switch (name) {
            case "login":
            case "log":
            case "entrar":
            case "l":
            case "register":
            case "reg":
            case "registrar":
            case "changepassword":
            case "changepass":
            case "mudarsenha":
            case "unregister":
            case "unreg":
                maskAll(secrets, spans.size());
                break;
            case "2fa":
            case "recovery":
                maskRecoveryArguments(secrets, spans, args);
                break;
            case "voidauth":
                maskAdminArguments(secrets, spans, args);
                break;
            default:
                break;
        }
        return secrets;
    }

    /** Player commands: every argument is a password or confirmation and must be masked. */
    private static void maskAll(Set<Integer> secrets, int count) {
        for (int index = 0; index < count; index++) secrets.add(index);
    }

    /** /2fa recover <code> <new-password> <new-password> and /2fa confirm <code>. */
    private static void maskRecoveryArguments(Set<Integer> secrets, List<int[]> spans, String args) {
        String sub = argumentText(args, spans.get(0)).toLowerCase(Locale.ROOT);
        if (sub.equals("recover") || sub.equals("confirm")) {
            for (int index = 1; index < spans.size(); index++) secrets.add(index);
        }
    }

    /** Admin commands: /voidauth register <player> <password> and /voidauth changepass <player> <password>. */
    private static void maskAdminArguments(Set<Integer> secrets, List<int[]> spans, String args) {
        String sub = argumentText(args, spans.get(0)).toLowerCase(Locale.ROOT);
        boolean passwordReset = sub.equals("register") || sub.equals("reg") || sub.equals("registrar")
                || sub.equals("changepass") || sub.equals("changepassword") || sub.equals("mudarsenha");
        if (passwordReset && spans.size() >= 3) secrets.add(2);
    }

    private static String maskToken(String token) {
        int length = token.length();
        if (length >= 2) {
            char first = token.charAt(0);
            char last = token.charAt(length - 1);
            if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
                return "" + first + MASK + last;
            }
        }
        return MASK;
    }

    private static String argumentText(String args, int[] span) {
        String token = args.substring(span[0], span[1]);
        int length = token.length();
        if (length >= 2) {
            char first = token.charAt(0);
            char last = token.charAt(length - 1);
            if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
                return token.substring(1, length - 1);
            }
        }
        return token;
    }
}
