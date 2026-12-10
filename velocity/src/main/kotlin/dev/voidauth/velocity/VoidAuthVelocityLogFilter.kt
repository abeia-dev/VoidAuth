package dev.voidauth.velocity

import com.velocitypowered.api.proxy.ProxyServer
import dev.voidauth.core.VoidAuthSensitiveLogSanitizer
import org.apache.logging.log4j.LogManager
import org.apache.logging.log4j.core.Filter
import org.apache.logging.log4j.core.LogEvent
import org.apache.logging.log4j.core.LoggerContext
import org.apache.logging.log4j.core.filter.AbstractFilter

/**
 * Drops formatted log events containing authentication secrets. Velocity logs the original command
 * as a parameter when log-command-executions is enabled, even when the command is forwarded.
 */
class VoidAuthVelocityLogFilter private constructor(private val context: LoggerContext) : AbstractFilter() {
    override fun filter(event: LogEvent?): Filter.Result {
        return try {
            val message = event?.message?.formattedMessage ?: return Filter.Result.NEUTRAL
            if (VoidAuthSensitiveLogSanitizer.sanitize(message) == message) Filter.Result.NEUTRAL
            else Filter.Result.DENY
        } catch (ex: RuntimeException) {
            Filter.Result.DENY
        }
    }

    fun remove() {
        context.configuration.rootLogger.removeFilter(this)
        context.updateLoggers()
    }

    companion object {
        @JvmStatic
        fun install(): VoidAuthVelocityLogFilter {
            // Resolve the proxy's context rather than a potentially isolated plugin context.
            val context = LogManager.getContext(ProxyServer::class.java.classLoader, false) as? LoggerContext
                ?: throw IllegalStateException("Velocity Log4j context is unavailable")
            val filter = VoidAuthVelocityLogFilter(context)
            context.configuration.rootLogger.addFilter(filter)
            context.updateLoggers()
            return filter
        }
    }
}
