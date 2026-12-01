import { useCallback, useEffect, useState } from "react";
import {
  AppState,
  Platform,
  Pressable,
  SafeAreaView,
  ScrollView,
  StatusBar,
  StyleSheet,
  Text,
  TextInput,
  View
} from "react-native";
import {
  getGatewayStatus,
  installPhoneASessionGrant,
  hasNotificationPermission,
  isBatteryOptimizationExempt,
  openBatteryOptimizationSettings,
  preparePhoneAKey,
  startSharing,
  stopSharing,
  type GatewayRuntimeState,
  type GatewayRuntimeStatus
} from "./modules/linko-gateway";

const INITIAL_STATUS: GatewayRuntimeStatus = {
  state: "IDLE",
  message: "Checking the Phone A gateway."
};

const STATUS_PRESENTATION: Record<
  GatewayRuntimeState,
  { label: string; title: string; color: string; background: string }
> = {
  IDLE: {
    label: "IDLE",
    title: "Gateway is stopped",
    color: "#596579",
    background: "#EEF1F5"
  },
  STARTING: {
    label: "STARTING",
    title: "Starting gateway",
    color: "#946200",
    background: "#FFF4D6"
  },
  RUNNING: {
    label: "RUNNING",
    title: "Gateway is running",
    color: "#167747",
    background: "#E5F5EC"
  },
  STOPPING: {
    label: "STOPPING",
    title: "Stopping gateway",
    color: "#946200",
    background: "#FFF4D6"
  },
  FAILED: {
    label: "FAILED",
    title: "Gateway could not start",
    color: "#B42318",
    background: "#FDECEC"
  }
};

function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  return "An unexpected error occurred while contacting the Android gateway.";
}

function ReadinessRow({
  label,
  value,
  detail
}: {
  label: string;
  value: string;
  detail: string;
}) {
  return (
    <View style={styles.readinessRow}>
      <View style={styles.readinessCopy}>
        <Text style={styles.rowLabel}>{label}</Text>
        <Text style={styles.rowDetail}>{detail}</Text>
      </View>
      <Text style={styles.rowValue}>{value}</Text>
    </View>
  );
}

export default function App() {
  const [gatewayStatus, setGatewayStatus] =
    useState<GatewayRuntimeStatus>(INITIAL_STATUS);
  const [notificationsGranted, setNotificationsGranted] =
    useState<boolean | null>(null);
  const [batteryExempt, setBatteryExempt] = useState<boolean | null>(null);
  const [actionBusy, setActionBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [phoneAPublicKey, setPhoneAPublicKey] = useState<string | null>(null);
  const [sessionGrant, setSessionGrant] = useState("");
  const [grantMessage, setGrantMessage] = useState<string | null>(null);

  const refreshStatus = useCallback(async () => {
    try {
      const [status, notificationPermission, batteryStatus] = await Promise.all([
        Promise.resolve(getGatewayStatus()),
        Promise.resolve(hasNotificationPermission()),
        Promise.resolve(isBatteryOptimizationExempt())
      ]);

      setGatewayStatus(status);
      setNotificationsGranted(notificationPermission);
      setBatteryExempt(batteryStatus);
    } catch (error) {
      setActionError(errorMessage(error));
    }
  }, []);

  useEffect(() => {
    void refreshStatus();

    const poller = setInterval(() => {
      void refreshStatus();
    }, 1000);

    const appStateSubscription = AppState.addEventListener("change", (state) => {
      if (state === "active") {
        void refreshStatus();
      }
    });

    return () => {
      clearInterval(poller);
      appStateSubscription.remove();
    };
  }, [refreshStatus]);

  const handlePrepareKey = () => {
    setActionBusy(true);
    setActionError(null);
    try {
      setPhoneAPublicKey(preparePhoneAKey());
    } catch (error) {
      setActionError(errorMessage(error));
    } finally {
      setActionBusy(false);
    }
  };

  const handleInstallGrant = async () => {
    setActionBusy(true);
    setActionError(null);
    setGrantMessage(null);

    try {
      const installed = await installPhoneASessionGrant(sessionGrant.trim());
      if (installed) {
        setGrantMessage("Approval verified and securely stored on this phone.");
        setSessionGrant("");
        await refreshStatus();
      } else {
        setActionError("Prepare the Phone A identity first, then import its signed approval.");
      }
    } catch (error) {
      setActionError(errorMessage(error));
    } finally {
      setActionBusy(false);
    }
  };

  const handleStart = async () => {
    setActionBusy(true);
    setActionError(null);

    try {
      const result = await startSharing();

      if (result === "PERMISSION_DENIED") {
        setActionError(
          "Notification permission was denied. Allow notifications in Android settings before starting Phone A."
        );
      } else if (result === "NOTIFICATION_PERMISSION_REQUIRED") {
        setActionError(
          "Android still reports that notification permission is required."
        );
      }

      await refreshStatus();
    } catch (error) {
      setActionError(errorMessage(error));
      await refreshStatus();
    } finally {
      setActionBusy(false);
    }
  };

  const handleStop = () => {
    setActionBusy(true);
    setActionError(null);

    try {
      stopSharing();
    } catch (error) {
      setActionError(errorMessage(error));
    } finally {
      setActionBusy(false);
      void refreshStatus();
    }
  };

  const statusPresentation = STATUS_PRESENTATION[gatewayStatus.state];
  const notificationsRequired = Number(Platform.Version) >= 33;
  const notificationLabel =
    notificationsGranted === null
      ? "Checking"
      : notificationsRequired
        ? notificationsGranted ? "Granted" : "Not granted"
        : "Not required on this Android version";
  const batteryLabel =
    batteryExempt === null
      ? "Checking"
      : batteryExempt
        ? "Exempt from optimization"
        : "Optimization is active";
  const startDisabled =
    actionBusy ||
    gatewayStatus.state === "STARTING" ||
    gatewayStatus.state === "RUNNING" ||
    gatewayStatus.state === "STOPPING";
  const stopDisabled =
    actionBusy ||
    gatewayStatus.state === "IDLE" ||
    gatewayStatus.state === "FAILED";

  return (
    <SafeAreaView style={styles.safeArea}>
      <StatusBar barStyle="dark-content" />
      <ScrollView
        contentContainerStyle={styles.content}
        keyboardShouldPersistTaps="handled"
      >
        <View style={styles.topRow}>
          <Text style={styles.wordmark}>LINKO</Text>
          <View style={styles.phaseTag}>
            <Text style={styles.phaseTagText}>PHASE 3 · PHONE A</Text>
          </View>
        </View>

        <Text style={styles.title}>Gateway test</Text>
        <Text style={styles.subtitle}>
          Check the Phone A service on this device before testing traffic forwarding.
        </Text>

        <View style={styles.statusCard}>
          <View style={styles.statusHeader}>
            <Text style={styles.sectionEyebrow}>GATEWAY STATUS</Text>
            <View
              style={[
                styles.statusPill,
                { backgroundColor: statusPresentation.background }
              ]}
            >
              <View
                style={[
                  styles.statusDot,
                  { backgroundColor: statusPresentation.color }
                ]}
              />
              <Text style={[styles.statusPillText, { color: statusPresentation.color }]}>
                {statusPresentation.label}
              </Text>
            </View>
          </View>

          <Text style={styles.statusTitle}>{statusPresentation.title}</Text>
          <Text style={styles.statusMessage}>{gatewayStatus.message}</Text>

          {gatewayStatus.state === "FAILED" ? (
            <View style={styles.errorDetail}>
              <Text style={styles.errorHeading}>STARTUP ERROR</Text>
              <Text style={styles.errorText}>{gatewayStatus.message}</Text>
            </View>
          ) : null}
        </View>

        <View style={styles.sectionHeader}>
          <Text style={styles.sectionTitle}>Device readiness</Text>
          <Text style={styles.sectionHint}>Android checks</Text>
        </View>

        <View style={styles.readinessCard}>
          <ReadinessRow
            label="Notifications"
            value={notificationLabel}
            detail="Required for the foreground gateway service on Android 13+."
          />
          <View style={styles.rowDivider} />
          <ReadinessRow
            label="Battery settings"
            value={batteryLabel}
            detail="Exemption helps Android keep the gateway alive in the background."
          />
          <Pressable
            accessibilityRole="button"
            onPress={() => {
              try {
                openBatteryOptimizationSettings();
              } catch (error) {
                setActionError(errorMessage(error));
              }
            }}
            style={({ pressed }) => [
              styles.settingsButton,
              pressed && styles.buttonPressed
            ]}
          >
            <Text style={styles.settingsButtonText}>Open battery settings</Text>
          </Pressable>
        </View>

        <View style={styles.keyCard}>
          <Text style={styles.sectionTitle}>Phone A identity</Text>
          <Text style={styles.keyDescription}>
            Create a WireGuard key pair on this phone. The private key is encrypted
            with Android Keystore and never displayed or sent out.
          </Text>
          <Pressable
            accessibilityRole="button"
            accessibilityState={{ disabled: actionBusy }}
            disabled={actionBusy}
            onPress={handlePrepareKey}
            style={({ pressed }) => [
              styles.keyButton,
              actionBusy && styles.buttonDisabled,
              pressed && !actionBusy && styles.buttonPressed
            ]}
          >
            <Text style={styles.keyButtonText}>
              "Prepare Phone A key"
            </Text>
          </Pressable>
          {phoneAPublicKey ? (
            <View style={styles.publicKeyBox}>
              <Text style={styles.publicKeyLabel}>PUBLIC KEY · SAFE TO SHARE WITH LINKO</Text>
              <Text selectable style={styles.publicKeyValue}>{phoneAPublicKey}</Text>
            </View>
          ) : null}
          <Text style={styles.keyFootnote}>
            This creates the device identity only. A verified control-plane approval
            is still required before a gateway session can be installed.
          </Text>
        </View>

        <View style={styles.grantCard}>
          <Text style={styles.sectionTitle}>Install signed approval</Text>
          <Text style={styles.keyDescription}>
            Paste the Base64 test grant. Android verifies it against the signing
            public key configured in this build before storing approved credentials.
          </Text>
          <TextInput
            accessibilityLabel="Signed Phone A session grant"
            autoCapitalize="none"
            autoCorrect={false}
            multiline
            editable={!actionBusy}
            onChangeText={setSessionGrant}
            placeholder="Paste signed grant here"
            placeholderTextColor="#8994A5"
            value={sessionGrant}
            style={styles.grantInput}
            textAlignVertical="top"
          />
          <Pressable
            accessibilityRole="button"
            accessibilityState={{ disabled: actionBusy || !sessionGrant.trim() }}
            disabled={actionBusy || !sessionGrant.trim()}
            onPress={handleInstallGrant}
            style={({ pressed }) => [
              styles.keyButton,
              (actionBusy || !sessionGrant.trim()) && styles.buttonDisabled,
              pressed && !actionBusy && styles.buttonPressed
            ]}
          >
            <Text style={styles.keyButtonText}>
              {actionBusy ? "Verifying…" : "Verify and install approval"}
            </Text>
          </Pressable>
          {grantMessage ? (
            <Text style={styles.grantSuccess}>{grantMessage}</Text>
          ) : null}
          <Text style={styles.keyFootnote}>
            No signing key is accepted from this text field. If this build has no
            trusted development key configured, installation is rejected.
          </Text>
        </View>

        <View style={styles.actions}>
          <Pressable
            accessibilityRole="button"
            accessibilityState={{ disabled: startDisabled }}
            disabled={startDisabled}
            onPress={handleStart}
            style={({ pressed }) => [
              styles.primaryButton,
              startDisabled && styles.buttonDisabled,
              pressed && !startDisabled && styles.buttonPressed
            ]}
          >
            <Text style={styles.primaryButtonText}>
              {actionBusy || gatewayStatus.state === "STARTING"
                ? "Please wait…"
                : "Start Phone A"}
            </Text>
          </Pressable>

          <Pressable
            accessibilityRole="button"
            accessibilityState={{ disabled: stopDisabled }}
            disabled={stopDisabled}
            onPress={handleStop}
            style={({ pressed }) => [
              styles.secondaryButton,
              stopDisabled && styles.buttonDisabled,
              pressed && !stopDisabled && styles.buttonPressed
            ]}
          >
            <Text style={styles.secondaryButtonText}>Stop gateway</Text>
          </Pressable>
        </View>

        {actionError ? (
          <View style={styles.actionError}>
            <Text style={styles.errorHeading}>ACTION ERROR</Text>
            <Text style={styles.errorText}>{actionError}</Text>
          </View>
        ) : null}

        <View style={styles.testNote}>
          <Text style={styles.noteTitle}>What this test proves</Text>
          <Text style={styles.noteText}>
            This screen checks that the app opens and the Android gateway service
            starts or reports its real error. Internet forwarding still requires
            an approved peer session stored securely on this phone.
          </Text>
        </View>

        <Text style={styles.footer}>LINKO · PHONE A ENGINEERING TEST</Text>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safeArea: {
    flex: 1,
    backgroundColor: "#F4F6F8"
  },
  content: {
    width: "100%",
    maxWidth: 560,
    alignSelf: "center",
    paddingHorizontal: 20,
    paddingTop: 22,
    paddingBottom: 36
  },
  topRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    marginBottom: 30
  },
  wordmark: {
    color: "#172B4D",
    fontSize: 18,
    fontWeight: "800",
    letterSpacing: 2.4
  },
  phaseTag: {
    paddingHorizontal: 11,
    paddingVertical: 7,
    borderRadius: 6,
    backgroundColor: "#E9EDF3"
  },
  phaseTagText: {
    color: "#56647A",
    fontSize: 10,
    fontWeight: "700",
    letterSpacing: 0.7
  },
  title: {
    color: "#152238",
    fontSize: 30,
    fontWeight: "700",
    letterSpacing: -0.8
  },
  subtitle: {
    color: "#637086",
    fontSize: 14,
    lineHeight: 21,
    marginTop: 8,
    marginBottom: 24
  },
  statusCard: {
    backgroundColor: "#FFFFFF",
    borderRadius: 14,
    borderWidth: 1,
    borderColor: "#E2E7EE",
    padding: 18,
    marginBottom: 26
  },
  statusHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between"
  },
  sectionEyebrow: {
    color: "#778397",
    fontSize: 10,
    fontWeight: "700",
    letterSpacing: 1
  },
  statusPill: {
    flexDirection: "row",
    alignItems: "center",
    gap: 7,
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 20
  },
  statusDot: {
    width: 7,
    height: 7,
    borderRadius: 4
  },
  statusPillText: {
    fontSize: 10,
    fontWeight: "800",
    letterSpacing: 0.5
  },
  statusTitle: {
    color: "#172B4D",
    fontSize: 20,
    fontWeight: "700",
    marginTop: 18
  },
  statusMessage: {
    color: "#5E6B80",
    fontSize: 13,
    lineHeight: 20,
    marginTop: 7
  },
  errorDetail: {
    backgroundColor: "#FFF2F1",
    borderRadius: 9,
    padding: 12,
    marginTop: 15
  },
  errorHeading: {
    color: "#B42318",
    fontSize: 10,
    fontWeight: "800",
    letterSpacing: 0.8,
    marginBottom: 5
  },
  errorText: {
    color: "#8F1D16",
    fontSize: 13,
    lineHeight: 19
  },
  sectionHeader: {
    flexDirection: "row",
    alignItems: "baseline",
    justifyContent: "space-between",
    marginBottom: 11
  },
  sectionTitle: {
    color: "#172B4D",
    fontSize: 17,
    fontWeight: "700"
  },
  sectionHint: {
    color: "#8490A1",
    fontSize: 11
  },
  readinessCard: {
    backgroundColor: "#FFFFFF",
    borderRadius: 14,
    borderWidth: 1,
    borderColor: "#E2E7EE",
    paddingHorizontal: 16,
    paddingTop: 3,
    paddingBottom: 12
  },
  readinessRow: {
    minHeight: 76,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 12
  },
  readinessCopy: {
    flex: 1
  },
  rowLabel: {
    color: "#26364D",
    fontSize: 14,
    fontWeight: "700"
  },
  rowDetail: {
    color: "#758196",
    fontSize: 11,
    lineHeight: 16,
    marginTop: 4
  },
  rowValue: {
    color: "#34445B",
    fontSize: 11,
    fontWeight: "700",
    maxWidth: 145,
    textAlign: "right"
  },
  rowDivider: {
    height: 1,
    backgroundColor: "#EDF0F4"
  },
  settingsButton: {
    alignSelf: "flex-start",
    paddingVertical: 10,
    paddingHorizontal: 2
  },
  settingsButtonText: {
    color: "#2457C5",
    fontSize: 12,
    fontWeight: "700"
  },
  keyCard: {
    backgroundColor: "#FFFFFF",
    borderRadius: 14,
    borderWidth: 1,
    borderColor: "#E2E7EE",
    padding: 16,
    marginTop: 20
  },
  keyDescription: {
    color: "#637086",
    fontSize: 12,
    lineHeight: 18,
    marginTop: 7
  },
  keyButton: {
    minHeight: 44,
    borderRadius: 9,
    backgroundColor: "#EAF0FA",
    alignItems: "center",
    justifyContent: "center",
    marginTop: 13
  },
  keyButtonText: {
    color: "#2457C5",
    fontSize: 13,
    fontWeight: "700"
  },
  publicKeyBox: {
    backgroundColor: "#F4F6F8",
    borderRadius: 8,
    padding: 11,
    marginTop: 12
  },
  publicKeyLabel: {
    color: "#778397",
    fontSize: 9,
    fontWeight: "800",
    letterSpacing: 0.6,
    marginBottom: 6
  },
  publicKeyValue: {
    color: "#34445B",
    fontSize: 11,
    lineHeight: 17,
    fontFamily: Platform.OS === "android" ? "monospace" : "Menlo"
  },
  keyFootnote: {
    color: "#758196",
    fontSize: 11,
    lineHeight: 16,
    marginTop: 10
  },
  grantCard: {
    backgroundColor: "#FFFFFF",
    borderRadius: 14,
    borderWidth: 1,
    borderColor: "#E2E7EE",
    padding: 16,
    marginTop: 16
  },
  grantInput: {
    minHeight: 112,
    maxHeight: 180,
    borderWidth: 1,
    borderColor: "#D7DEE8",
    borderRadius: 8,
    padding: 11,
    marginTop: 13,
    color: "#26364D",
    fontSize: 12,
    lineHeight: 18
  },
  grantSuccess: {
    color: "#167747",
    fontSize: 12,
    lineHeight: 18,
    fontWeight: "700",
    marginTop: 10
  },
  actions: {
    gap: 10,
    marginTop: 22
  },
  primaryButton: {
    minHeight: 52,
    borderRadius: 10,
    backgroundColor: "#2457C5",
    alignItems: "center",
    justifyContent: "center"
  },
  primaryButtonText: {
    color: "#FFFFFF",
    fontSize: 15,
    fontWeight: "700"
  },
  secondaryButton: {
    minHeight: 50,
    borderRadius: 10,
    borderWidth: 1,
    borderColor: "#CBD3DE",
    backgroundColor: "#FFFFFF",
    alignItems: "center",
    justifyContent: "center"
  },
  secondaryButtonText: {
    color: "#34445B",
    fontSize: 14,
    fontWeight: "700"
  },
  buttonDisabled: {
    opacity: 0.45
  },
  buttonPressed: {
    opacity: 0.75
  },
  actionError: {
    backgroundColor: "#FFF2F1",
    borderColor: "#F1C9C6",
    borderWidth: 1,
    borderRadius: 10,
    padding: 13,
    marginTop: 15
  },
  testNote: {
    backgroundColor: "#EAF0FA",
    borderRadius: 12,
    padding: 15,
    marginTop: 22
  },
  noteTitle: {
    color: "#203C69",
    fontSize: 13,
    fontWeight: "700",
    marginBottom: 5
  },
  noteText: {
    color: "#4D607E",
    fontSize: 12,
    lineHeight: 18
  },
  footer: {
    color: "#929CAB",
    fontSize: 9,
    fontWeight: "700",
    letterSpacing: 1,
    textAlign: "center",
    marginTop: 28
  }
});
