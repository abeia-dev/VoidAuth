package dev.voidauth.velocity

import org.apache.logging.log4j.core.Filter
import org.apache.logging.log4j.core.impl.Log4jLogEvent
import org.apache.logging.log4j.message.ParameterizedMessage
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class VoidAuthVelocityLogFilterTest {
    @Test
    fun `drops formatted proxy command events containing secrets`() {
        val filter = VoidAuthVelocityLogFilter.install()
        try {
            val sensitive = Log4jLogEvent.newBuilder()
                .setMessage(ParameterizedMessage("{} -> executed command /{}", "player", "register testpass testpass"))
                .build()
            val ordinary = Log4jLogEvent.newBuilder()
                .setMessage(ParameterizedMessage("{} -> executed command /{}", "player", "server lobby"))
                .build()
            assertEquals(Filter.Result.DENY, filter.filter(sensitive))
            assertEquals(Filter.Result.NEUTRAL, filter.filter(ordinary))
        } finally {
            filter.remove()
        }
    }
}
