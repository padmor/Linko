package com.linko.gateway

/**
 * Small in-process status bridge for the temporary Phone A test screen.
 *
 * The snapshot contains only state and a safe diagnostic message. It never
 * includes session credentials, keys, relay tokens, or packet contents.
 */
internal data class GatewayRuntimeSnapshot(
    val state: String,
    val message: String
)

internal object GatewayRuntimeStatus {
    @Volatile
    private var current = GatewayRuntimeSnapshot(
        state = STATE_IDLE,
        message = "Gateway has not been started."
    )

    fun markStarting() {
        current = GatewayRuntimeSnapshot(
            state = STATE_STARTING,
            message = "Starting the Phone A gateway."
        )
    }

    fun markRunning() {
        current = GatewayRuntimeSnapshot(
            state = STATE_RUNNING,
            message = "Phone A gateway is running."
        )
    }

    fun markStopping() {
        current = GatewayRuntimeSnapshot(
            state = STATE_STOPPING,
            message = "Stopping the Phone A gateway."
        )
    }

    fun markIdle(message: String = "Phone A gateway is stopped.") {
        current = GatewayRuntimeSnapshot(
            state = STATE_IDLE,
            message = message
        )
    }

    fun markFailed(reason: String?) {
        val safeMessage = reason
            ?.trim()
            ?.take(MAX_MESSAGE_LENGTH)
            ?.takeIf { it.isNotEmpty() }
            ?: "Gateway startup failed. Check the Android service and session setup."

        current = GatewayRuntimeSnapshot(
            state = STATE_FAILED,
            message = safeMessage
        )
    }

    fun snapshot(): GatewayRuntimeSnapshot = current

    const val STATE_IDLE = "IDLE"
    const val STATE_STARTING = "STARTING"
    const val STATE_RUNNING = "RUNNING"
    const val STATE_STOPPING = "STOPPING"
    const val STATE_FAILED = "FAILED"

    private const val MAX_MESSAGE_LENGTH = 240
}
