package com.linko.gateway

import org.junit.Assert.assertEquals
import org.junit.Test

class GatewayRuntimeStatusTest {
    @Test
    fun exposesGatewayLifecycleTransitions() {
        GatewayRuntimeStatus.markIdle()
        assertEquals(GatewayRuntimeStatus.STATE_IDLE, GatewayRuntimeStatus.snapshot().state)

        GatewayRuntimeStatus.markStarting()
        assertEquals(GatewayRuntimeStatus.STATE_STARTING, GatewayRuntimeStatus.snapshot().state)

        GatewayRuntimeStatus.markRunning()
        assertEquals(GatewayRuntimeStatus.STATE_RUNNING, GatewayRuntimeStatus.snapshot().state)

        GatewayRuntimeStatus.markStopping()
        assertEquals(GatewayRuntimeStatus.STATE_STOPPING, GatewayRuntimeStatus.snapshot().state)

        GatewayRuntimeStatus.markIdle("Test gateway stopped.")
        assertEquals(GatewayRuntimeStatus.STATE_IDLE, GatewayRuntimeStatus.snapshot().state)
        assertEquals("Test gateway stopped.", GatewayRuntimeStatus.snapshot().message)
    }

    @Test
    fun keepsStartupFailureVisible() {
        GatewayRuntimeStatus.markFailed("No approved Phone A session credentials are stored")

        val snapshot = GatewayRuntimeStatus.snapshot()
        assertEquals(GatewayRuntimeStatus.STATE_FAILED, snapshot.state)
        assertEquals("No approved Phone A session credentials are stored", snapshot.message)
    }

    @Test
    fun boundsDiagnosticMessageLength() {
        GatewayRuntimeStatus.markFailed("x".repeat(500))

        assertEquals(240, GatewayRuntimeStatus.snapshot().message.length)
    }
}
