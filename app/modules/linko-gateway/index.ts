import { requireNativeModule } from "expo";

export type GatewayRuntimeState =
  | "IDLE"
  | "STARTING"
  | "RUNNING"
  | "STOPPING"
  | "FAILED";

export interface GatewayRuntimeStatus {
  state: GatewayRuntimeState;
  message: string;
}

type GatewayStartResult =
  | "REQUESTED"
  | "NOTIFICATION_PERMISSION_REQUIRED";

interface LinkoGatewayNativeModule {
  requestNotificationPermission(): Promise<boolean>;
  hasNotificationPermission(): boolean;
  getGatewayStatus(): GatewayRuntimeStatus;
  preparePhoneAKey(): string;
  installPhoneASessionGrant(encodedGrant: string): Promise<boolean>;
  isBatteryOptimizationExempt(): boolean;
  openBatteryOptimizationSettings(): void;
  startSharing(): GatewayStartResult;
  stopSharing(): void;
}

const nativeGateway =
  requireNativeModule<LinkoGatewayNativeModule>("LinkoGateway");

export async function startSharing(): Promise<GatewayStartResult | "PERMISSION_DENIED"> {
  const permissionGranted =
    await nativeGateway.requestNotificationPermission();

  if (!permissionGranted) {
    return "PERMISSION_DENIED";
  }

  return nativeGateway.startSharing();
}

export function preparePhoneAKey(): string {
  return nativeGateway.preparePhoneAKey();
}

export function installPhoneASessionGrant(encodedGrant: string): Promise<boolean> {
  return nativeGateway.installPhoneASessionGrant(encodedGrant);
}

export function getGatewayStatus(): GatewayRuntimeStatus {
  return nativeGateway.getGatewayStatus();
}

export function hasNotificationPermission(): boolean {
  return nativeGateway.hasNotificationPermission();
}

export function isBatteryOptimizationExempt(): boolean {
  return nativeGateway.isBatteryOptimizationExempt();
}

export function openBatteryOptimizationSettings(): void {
  nativeGateway.openBatteryOptimizationSettings();
}

export function stopSharing(): void {
  nativeGateway.stopSharing();
}
