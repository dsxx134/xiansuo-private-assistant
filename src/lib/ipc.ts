import { invoke } from "@tauri-apps/api/core";

export type RuntimeReadinessState =
  | "env_unready"
  | "version_gated"
  | "key_missing_or_invalid"
  | "ready";

export type VersionGateLevel = "green" | "yellow" | "red";

export type DirectoryProbeStatus =
  | "readable"
  | "permission_denied"
  | "not_found"
  | "timed_out"
  | "io_error";

export type KeyImportFormat = "single_master_key" | "per_db_json";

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
  macosKeychainSupported: boolean;
  snsDualChannelMediaSupported: boolean;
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

export interface DiscoveredAccountSummary {
  maskedLabel: string;
  accountDirName: string;
  hasDbStorage: boolean;
  hasSnsDb: boolean;
  hasContactDb: boolean;
  hasSnsImgCache: boolean;
}

export interface DirectoryProbeResult {
  status: DirectoryProbeStatus;
  readinessState: RuntimeReadinessState;
  dataDirExists: boolean;
  fullDiskAccessGranted: boolean;
  timedOut: boolean;
  elapsedMs: number;
  accountCount: number;
  discoveredAccounts: DiscoveredAccountSummary[];
  summary: string;
  nextAction: string;
}

export interface OpenSettingsResult {
  opened: boolean;
  targetUrl: string;
  message: string;
}

export interface ImportLocalKeysRequest {
  keyText?: string | null;
  keyFilePath?: string | null;
  accountDirName?: string | null;
  customDbStorageDir?: string | null;
  saveToKeychain?: boolean;
}

export interface ImportLocalKeysResponse {
  state: RuntimeReadinessState;
  format: KeyImportFormat;
  verifiedDatabases: string[];
  keyCount: number;
  savedToKeychain: boolean;
  accountSlot: string;
  summary: string;
}

export interface KeychainStatusResponse {
  hasSavedKey: boolean;
  accountSlot: string;
  format?: KeyImportFormat | null;
  keyCount: number;
  source: string;
}

export interface SnsPreviewRequest {
  accountDirName?: string | null;
  customAccountDir?: string | null;
  customKvcommDirs?: string[] | null;
  limit?: number;
  offset?: number;
  allowCloudFallback?: boolean;
}

export type SnsMediaSource =
  | { kind: "local_cache"; mt: number; cache_key: string }
  | { kind: "cloud_fallback" }
  | { kind: "unavailable" };

export interface SnsPreviewMedia {
  mediaId?: string | null;
  source: SnsMediaSource;
  available: boolean;
  statusLabel: string;
  mime?: string | null;
  bytesLen: number;
  dataUrl?: string | null;
  diagnostic?: string | null;
}

export interface SnsPreviewPost {
  id: string;
  tid: string;
  username: string;
  nickname: string;
  createTime: number;
  contentDesc: string;
  media: SnsPreviewMedia[];
}

export interface SnsPreviewResponse {
  totalReturned: number;
  filteredGhostCount: number;
  imageKeysDerived: boolean;
  posts: SnsPreviewPost[];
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

export async function probeMacosWechatAccess(options?: {
  timeoutMs?: number;
  customDir?: string | null;
}): Promise<DirectoryProbeResult> {
  return invoke<DirectoryProbeResult>("probe_macos_wechat_access", {
    timeoutMs: options?.timeoutMs ?? null,
    customDir: options?.customDir ?? null,
  });
}

export async function openMacosFullDiskAccessSettings(): Promise<OpenSettingsResult> {
  return invoke<OpenSettingsResult>("open_macos_full_disk_access_settings");
}

export async function importLocalDbKeys(
  request: ImportLocalKeysRequest
): Promise<ImportLocalKeysResponse> {
  return invoke<ImportLocalKeysResponse>("import_local_db_keys", { request });
}

export async function getSavedKeychainStatus(
  accountSlot?: string | null
): Promise<KeychainStatusResponse> {
  return invoke<KeychainStatusResponse>("get_saved_keychain_status", {
    accountSlot: accountSlot ?? null,
  });
}

export async function clearSavedKeychainKeys(
  accountSlot?: string | null
): Promise<boolean> {
  return invoke<boolean>("clear_saved_keychain_keys", {
    accountSlot: accountSlot ?? null,
  });
}

export async function loadSnsMomentsPreview(
  request: SnsPreviewRequest
): Promise<SnsPreviewResponse> {
  return invoke<SnsPreviewResponse>("load_sns_moments_preview", { request });
}
