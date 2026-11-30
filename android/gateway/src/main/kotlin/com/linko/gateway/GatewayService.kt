package com.linko.gateway

import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Owns the foreground lifetime of a Phone A gateway session.
 *
 * Session secrets are deliberately not accepted in Intent extras. The engine
 * reads an approved session from the encrypted credential store.
 */
class GatewayService : Service() {
    private val gatewayExecutor = Executors.newSingleThreadExecutor { task ->
        Thread(task, "linko-gateway").apply { isDaemon = true }
    }
    private val mainHandler = Handler(Looper.getMainLooper())
    private val destroyed = AtomicBoolean(false)

    // Accessed only on gatewayExecutor.
    private var activeGateway: GatewayEngine? = null

    override fun onCreate() {
        super.onCreate()
        GatewayEngineRegistry.installIfAbsent(GoGatewayEngineFactory())
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> startSharing(startId)
            ACTION_STOP -> stopSharing(startId)
            else -> stopSelfResult(startId)
        }

        // A session is never restarted without a fresh, visible user action.
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        destroyed.set(true)

        gatewayExecutor.execute {
            val stopError = closeActiveGateway()
            if (stopError != null) {
                GatewayRuntimeStatus.markFailed(
                    "Gateway cleanup failed: ${stopError.message}"
                )
            } else if (
                GatewayRuntimeStatus.snapshot().state != GatewayRuntimeStatus.STATE_FAILED
            ) {
                GatewayRuntimeStatus.markIdle("Gateway service stopped.")
            }
        }
        gatewayExecutor.shutdown()

        super.onDestroy()
    }

    private fun startSharing(startId: Int) {
        GatewayRuntimeStatus.markStarting()

        if (!GatewayNotificationPermission.isGranted(this)) {
            GatewayRuntimeStatus.markFailed(
                "Notification permission is required before Phone A can run."
            )
            stopSelfResult(startId)
            return
        }

        GatewayNotification.createChannel(this)

        try {
            val notification = GatewayNotification.build(
                this,
                getString(R.string.gateway_notification_starting)
            )

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    GatewayNotification.NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(GatewayNotification.NOTIFICATION_ID, notification)
            }
        } catch (error: SecurityException) {
            GatewayRuntimeStatus.markFailed(
                error.message ?: "Android denied permission to start the gateway service."
            )
            stopSelfResult(startId)
            return
        }

        gatewayExecutor.execute {
            if (destroyed.get()) {
                GatewayRuntimeStatus.markIdle("Gateway start was cancelled.")
                return@execute
            }

            if (activeGateway != null) {
                GatewayRuntimeStatus.markRunning()
                return@execute
            }

            var candidate: GatewayEngine? = null
            try {
                candidate = GatewayEngineRegistry.create(applicationContext)
                candidate.start()

                if (destroyed.get()) {
                    candidate.stop()
                    GatewayRuntimeStatus.markIdle("Gateway start was cancelled.")
                    return@execute
                }

                activeGateway = candidate
                GatewayRuntimeStatus.markRunning()

                mainHandler.post {
                    if (!destroyed.get()) {
                        val notificationManager =
                            getSystemService(NotificationManager::class.java)
                        runCatching {
                            notificationManager.notify(
                                GatewayNotification.NOTIFICATION_ID,
                                GatewayNotification.build(
                                    this,
                                    getString(R.string.gateway_notification_active)
                                )
                            )
                        }
                    }
                }
            } catch (error: Exception) {
                runCatching { candidate?.stop() }
                activeGateway = null
                GatewayRuntimeStatus.markFailed(error.message)

                mainHandler.post {
                    if (!destroyed.get()) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelfResult(startId)
                    }
                }
            }
        }
    }

    private fun stopSharing(startId: Int) {
        GatewayRuntimeStatus.markStopping()

        gatewayExecutor.execute {
            val stopError = closeActiveGateway()
            if (stopError == null) {
                GatewayRuntimeStatus.markIdle()
            } else {
                GatewayRuntimeStatus.markFailed(
                    "Could not stop the Phone A gateway: ${stopError.message}"
                )
            }

            mainHandler.post {
                if (!destroyed.get()) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelfResult(startId)
                }
            }
        }
    }

    private fun closeActiveGateway(): Exception? {
        val gateway = activeGateway ?: return null
        activeGateway = null
        return try {
            gateway.stop()
            null
        } catch (error: Exception) {
            error
        }
    }

    companion object {
        internal const val ACTION_START = "com.linko.gateway.action.START"
        internal const val ACTION_STOP = "com.linko.gateway.action.STOP"
    }
}
