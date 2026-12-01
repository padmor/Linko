package com.linko.gatewayexpo

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.util.Base64
import com.linko.gateway.BuildConfig
import com.linko.gateway.GatewayCredentialStore
import com.linko.gateway.GatewayRuntimeStatus
import com.linko.gateway.PendingPhoneAKeyStore
import com.linko.gateway.PhoneASessionGrantEnvelope
import com.linko.gateway.PhoneASessionGrantInstaller
import com.linko.gateway.PhoneASessionGrantVerifier
import com.linko.mobile.Mobile
import com.linko.gateway.GatewayServiceController
import expo.modules.interfaces.permissions.PermissionsStatus
import expo.modules.kotlin.Promise
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition

class LinkoGatewayModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("LinkoGateway")

    AsyncFunction("requestNotificationPermission") { promise: Promise ->
      val context = appContext.reactContext
        ?: throw IllegalStateException("Linko app context is unavailable")

      if (
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
        context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
        PackageManager.PERMISSION_GRANTED
      ) {
        promise.resolve(true)
        return@AsyncFunction
      }

      val permissions = appContext.permissions
        ?: throw IllegalStateException("Expo permissions module is unavailable")

      permissions.askForPermissions({ permissionResults ->
        val granted = permissionResults[Manifest.permission.POST_NOTIFICATIONS]?.status ==
          PermissionsStatus.GRANTED
        promise.resolve(granted)
      }, Manifest.permission.POST_NOTIFICATIONS)
    }

    Function("hasNotificationPermission") {
      val context = appContext.reactContext
        ?: throw IllegalStateException("Linko app context is unavailable")

      Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
        context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
        PackageManager.PERMISSION_GRANTED
    }

    Function("preparePhoneAKey") {
      val context = appContext.reactContext
        ?: throw IllegalStateException("Linko app context is unavailable")
      val keyStore = PendingPhoneAKeyStore(context.applicationContext)
      keyStore.readPublicKeyHex() ?: run {
        val keyPair = Mobile.generatePhoneAKeyPair()
        try {
          keyStore.saveKeyPair(keyPair)
          keyStore.readPublicKeyHex()
            ?: throw IllegalStateException("Phone A public key was not saved")
        } finally {
          keyPair.fill(0)
        }
      }
    }

    /**
     * Imports a signed development grant. The trusted signing public key is
     * read only from the native build configuration; JavaScript cannot supply
     * or replace the trust anchor.
     */
    AsyncFunction("installPhoneASessionGrant") { encodedGrant: String ->
      val context = appContext.reactContext
        ?: throw IllegalStateException("Linko app context is unavailable")
      val configuredKey = BuildConfig.LINKO_SESSION_GRANT_SIGNING_PUBLIC_KEY
      if (configuredKey.isBlank()) {
        throw IllegalStateException(
          "No development grant signing key is configured in this Android build"
        )
      }

      val trustedKey = try {
        Base64.decode(configuredKey, Base64.DEFAULT)
      } catch (error: IllegalArgumentException) {
        throw IllegalStateException("Configured development signing key is invalid", error)
      }
      if (trustedKey.size != PhoneASessionGrantVerifier.ED25519_PUBLIC_KEY_BYTES) {
        trustedKey.fill(0)
        throw IllegalStateException("Configured development signing key must be 32 bytes")
      }

      val envelope = PhoneASessionGrantEnvelope.decodeBase64(encodedGrant)
      try {
        val verifier = PhoneASessionGrantVerifier(
          trustedSigningPublicKey = trustedKey,
          signatureVerifier = GoSessionGrantSignatureVerifier()
        )
        val installer = PhoneASessionGrantInstaller(
          pendingKeyStore = PendingPhoneAKeyStore(context.applicationContext),
          credentialStore = GatewayCredentialStore(context.applicationContext),
          verifier = verifier
        )
        installer.install(envelope, System.currentTimeMillis() / 1000L)
      } finally {
        envelope.fill(0)
        trustedKey.fill(0)
      }
    }

    Function("getGatewayStatus") {
      val snapshot = GatewayRuntimeStatus.snapshot()
      mapOf(
        "state" to snapshot.state,
        "message" to snapshot.message
      )
    }

    Function("isBatteryOptimizationExempt") {
      val context = appContext.reactContext
        ?: throw IllegalStateException("Linko app context is unavailable")

      if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
        return@Function true
      }

      val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        ?: throw IllegalStateException("Android power service is unavailable")

      powerManager.isIgnoringBatteryOptimizations(context.packageName)
    }

    Function("openBatteryOptimizationSettings") {
      val context = appContext.reactContext
        ?: throw IllegalStateException("Linko app context is unavailable")

      val intent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

      context.startActivity(intent)
    }

    Function("startSharing") {
      val context = appContext.reactContext
        ?: throw IllegalStateException("Linko app context is unavailable")

      GatewayServiceController.startFromVisibleUi(context).name
    }

    Function("stopSharing") {
      val context = appContext.reactContext
        ?: throw IllegalStateException("Linko app context is unavailable")

      GatewayServiceController.stopSharing(context)
    }
  }
}
