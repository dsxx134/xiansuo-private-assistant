import { invoke } from "@tauri-apps/api/core";

export type RuntimeReadinessState =
  | "env_unready"
  | "version_gated"
  | "key_missing_or_invalid"
  | "ready";

export type VersionGateLevel = "green" | "yellow" | "red";

export interface DiagnosticCheck {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
}

export interface RuntimeCheckInput {
  platform?: string | null;
  dataDirExists: boolean;
  fullDiskAccessGranted?: boolean;
  wechatVersion?: string | null;
  yellowRiskAcknowledged?: boolean;
  dbKeyHex?: string | null;
}

export interface RuntimeEvaluation {
  platform: string;
  state: RuntimeReadinessState;
  versionLevel?: VersionGateLevel | null;
  readOnlyMode: boolean;
  summary: string;
  nextAction: string;
  checks: DiagnosticCheck[];
}

export interface HealthCheckResponse {
  appName: string;
  appVersion: string;
  platform: string;
  arch: string;
  readOnlyMode: boolean;
  state: RuntimeReadinessState;
  summary: string;
  nextAction: string;
  checks: DiagnosticCheck[];
}

export interface EngineCapabilities {
  productName: string;
  readOnlySqlcipher: boolean;
  pureDiskImageKeys: boolean;
  zeroProcessInjection: boolean;
  windowsDbKeySupported: boolean;
  supportedStates: RuntimeReadinessState[];
}

export interface SessionReadySummary {
  state: RuntimeReadinessState;
  platform: string;
  readOnlyMode: boolean;
  keyHexLength: number;
  summary: string;
}

export interface CommandError {
  code: string;
  state: RuntimeReadinessState;
  message: string;
  recoverable: boolean;
  nextAction: string;
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function isCommandError(value: unknown): value is CommandError {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  return (
    typeof obj.code === "string" &&
    typeof obj.state === "string" &&
    typeof obj.message === "string" &&
    typeof obj.recoverable === "boolean" &&
    typeof obj.nextAction === "string"
  );
}

export async function healthCheck(): Promise<HealthCheckResponse> {
  return invoke<HealthCheckResponse>("health_check");
}

export async function getEngineCapabilities(): Promise<EngineCapabilities> {
  return invoke<EngineCapabilities>("get_engine_capabilities");
}

export async function evaluateRuntimeState(
  input: RuntimeCheckInput
): Promise<RuntimeEvaluation> {
  return invoke<RuntimeEvaluation>("evaluate_runtime_state", { input });
}

export async function validateSessionRequest(
  input: RuntimeCheckInput
): Promise<SessionReadySummary> {
  return invoke<SessionReadySummary>("validate_session_request", { input });
}
