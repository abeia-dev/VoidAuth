/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 * Porção derivada do OpeNLogin (MIT), veja licenses/openlogin-MIT.txt
 */

package dev.voidauth.bukkit;

import dev.voidauth.core.VoidAuthSensitiveLogSanitizer;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.core.Filter;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.config.LoggerConfig;
import org.apache.logging.log4j.core.filter.AbstractFilter;
import org.apache.logging.log4j.message.Message;

/** Drops command log lines that contain authentication secrets. */
final class VoidAuthLog4jFilter extends AbstractFilter {
    private static VoidAuthLog4jFilter instance;

    private VoidAuthLog4jFilter() { }

    static synchronized void install() {
        if (instance != null) return;
        instance = new VoidAuthLog4jFilter();
        ((org.apache.logging.log4j.core.LoggerContext) LogManager.getContext(false)).getConfiguration().getRootLogger().addFilter(instance);
    }

    static synchronized void uninstall() {
        if (instance == null) return;
        ((org.apache.logging.log4j.core.LoggerContext) LogManager.getContext(false)).getConfiguration().getRootLogger().removeFilter(instance);
        instance = null;
    }

    private static Result sanitize(Message message) {
        if (message == null) return Result.NEUTRAL;
        String formatted = message.getFormattedMessage();
        String sanitized = VoidAuthSensitiveLogSanitizer.sanitize(formatted);
        return sanitized.equals(formatted) ? Result.NEUTRAL : Result.DENY;
    }

    private static Result sanitize(String message) {
        if (message == null) return Result.NEUTRAL;
        return VoidAuthSensitiveLogSanitizer.sanitize(message).equals(message) ? Result.NEUTRAL : Result.DENY;
    }

    @Override public Result filter(LogEvent event) {
        return event == null ? Result.NEUTRAL : sanitize(event.getMessage());
    }

    @Override public Result filter(Logger logger, Level level, Marker marker, Message msg, Throwable t) {
        return sanitize(msg);
    }

    @Override public Result filter(Logger logger, Level level, Marker marker, String msg, Object... params) {
        return sanitize(msg);
    }

    @Override public Result filter(Logger logger, Level level, Marker marker, Object msg, Throwable t) {
        return msg == null ? Result.NEUTRAL : sanitize(msg.toString());
    }
}
