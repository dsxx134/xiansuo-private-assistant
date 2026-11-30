import { invoke } from "@tauri-apps/api/core";

export type RuntimeReadinessState =
  | "env_unready"
  | "version_gated"
  | "key_missing_or_invalid"
  | "ready";

export type VersionGateLevel = "green" | "yellow" | "red";

export type VersionDetectionSource =
  | "pe_weixin_dll"
  | "pe_weixin_exe"
  | "pe_wechat_exe"
  | "install_dir_subdir"
  | "not_found";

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
  credentialBackend: string;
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

export interface VersionGateDecision {
  level: VersionGateLevel;
  detectedVersion?: string | null;
  reason: string;
  greenPolicySummary: string;
  requiresConfirmation: boolean;
  allowsKeyCapture: boolean;
}

export interface AccountInfo {
  accountId: string;
  accountFingerprint: string;
  hasSessionDb: boolean;
  hasContactDb: boolean;
  hasSnsDb: boolean;
  messageDbCount: number;
  hasStoredDbKey: boolean;
  hasStoredImageKeys: boolean;
}

export interface WindowsEnvironmentProbeRequest {
  installDir?: string | null;
  dataDir?: string | null;
  accountId?: string | null;
  kvcommDirs?: string[] | null;
  yellowRiskAcknowledged?: boolean;
}

export interface WindowsEnvironmentReport {
  platform: string;
  state: RuntimeReadinessState;
  wechatInstalled: boolean;
  dataDirExists: boolean;
  versionGate: VersionGateDecision;
  versionSource: VersionDetectionSource;
  processTouched: boolean;
  readOnlyMode: boolean;
  storageBackend: string;
  accounts: AccountInfo[];
  selectedAccountId?: string | null;
  kvcommDirsFound: number;
  summary: string;
  nextAction: string;
  checks: DiagnosticCheck[];
}

export interface CaptureWindowsKeyRequest {
  installDir?: string | null;
  dataDir?: string | null;
  accountId?: string | null;
  yellowRiskAcknowledged?: boolean;
  userCancelled?: boolean;
  timeoutSecs?: number | null;
  pid?: number | null;
}

export interface CaptureWindowsKeyResult {
  accountId: string;
  accountFingerprint: string;
  state: RuntimeReadinessState;
  storageBackend: string;
  keyHexLength: number;
  verifiedOffline: boolean;
  wechatVersion: string;
  versionLevel: VersionGateLevel;
  processDetached: boolean;
  summary: string;
}

export interface CancelCaptureResult {
  interrupted: boolean;
  message: string;
}

export interface SaveAccountKeyRequest {
  dataDir?: string | null;
  accountId?: string | null;
  dbKeyHex: string;
}

export interface SaveAccountKeyResult {
  accountId: string;
  accountFingerprint: string;
  state: RuntimeReadinessState;
  storageBackend: string;
  keyHexLength: number;
  verifiedOffline: boolean;
  summary: string;
}

export interface DeleteAccountKeyRequest {
  dataDir?: string | null;
  accountId?: string | null;
}

export interface DeleteAccountKeyResult {
  accountId: string;
  deleted: boolean;
  storageBackend: string;
  state: RuntimeReadinessState;
}

export interface OfflineAccountRequest {
  dataDir?: string | null;
  accountId?: string | null;
}

export interface OfflineSessionSummary {
  accountId: string;
  accountFingerprint: string;
  state: RuntimeReadinessState;
  readOnlyMode: boolean;
  offlineVerified: boolean;
  processTouched: boolean;
  storageBackend: string;
  contactCount: number;
  sessionCount: number;
  momentCount: number;
  hasImageKeys: boolean;
}

export interface ListContactsRequest {
  dataDir?: string | null;
  accountId?: string | null;
  keyword?: string | null;
  limit?: number | null;
}

export interface ContactSummary {
  username: string;
  displayName: string;
  nickName: string;
  remark: string;
  alias: string;
  localType: number;
  isGroup: boolean;
}

export interface ListSessionsRequest {
  dataDir?: string | null;
  accountId?: string | null;
  limit?: number | null;
}

export interface ChatSessionSummary {
  username: string;
  displayName: string;
  summary: string;
  lastTimestamp: number;
  unreadCount: number;
  lastMsgType: number;
}

export interface ListMessagesRequest {
  dataDir?: string | null;
  accountId?: string | null;
  sessionId: string;
  limit?: number | null;
  offset?: number | null;
}

export interface ChatMessageItem {
  localId: number;
  serverId: string;
  createTime: number;
  localType: number;
  isSend: boolean;
  senderUsername: string;
  senderName: string;
  parsedContent: string;
  imageMd5?: string | null;
  imageDatName?: string | null;
}

export interface SnsMediaItem {
  url: string;
  thumb: string;
  md5?: string | null;
}

export interface SnsCommentItem {
  id: string;
  nickname: string;
  content: string;
}

export interface SnsPostItem {
  id: string;
  tid: string;
  username: string;
  nickname: string;
  createTime: number;
  contentDesc: string;
  type: number;
  media: SnsMediaItem[];
  likes: string[];
  comments: SnsCommentItem[];
}

export interface ListMomentsRequest {
  dataDir?: string | null;
  accountId?: string | null;
  usernames?: string[];
  keyword?: string | null;
  limit?: number | null;
  offset?: number | null;
}

export interface MomentsPage {
  totalReturned: number;
  posts: SnsPostItem[];
  offlineOnly: boolean;
  processTouched: boolean;
}

export interface DeriveImageKeysRequest {
  dataDir?: string | null;
  accountId?: string | null;
  wxid?: string | null;
  kvcommDirs?: string[] | null;
  scanBudget?: number | null;
}

export interface DeriveImageKeysResult {
  accountId: string;
  verified: boolean;
  xorVerified: boolean;
  verification: string;
  sourcesCount: number;
  storageBackend: string;
  storedInVault: boolean;
  processTouched: boolean;
}

export interface DecryptImageRequest {
  dataDir?: string | null;
  accountId?: string | null;
  imagePath: string;
  autoDerive?: boolean;
  kvcommDirs?: string[] | null;
  includePreviewDataUrl?: boolean;
}

export interface DecryptImageResult {
  ext: string;
  mimeType: string;
  byteLength: number;
  wasWxgf: boolean;
  verifiedMagic: boolean;
  sha256Hex: string;
  previewDataUrl?: string | null;
  processTouched: boolean;
  sourceUntouched: boolean;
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

export async function probeWindowsEnvironment(
  request: WindowsEnvironmentProbeRequest = {}
): Promise<WindowsEnvironmentReport> {
  return invoke<WindowsEnvironmentReport>("probe_windows_environment", { request });
}

export async function captureWindowsDbKey(
  request: CaptureWindowsKeyRequest = {}
): Promise<CaptureWindowsKeyResult> {
  return invoke<CaptureWindowsKeyResult>("capture_windows_db_key", { request });
}

export async function cancelWindowsKeyCapture(): Promise<CancelCaptureResult> {
  return invoke<CancelCaptureResult>("cancel_windows_key_capture");
}

export async function saveAccountDbKey(
  request: SaveAccountKeyRequest
): Promise<SaveAccountKeyResult> {
  return invoke<SaveAccountKeyResult>("save_account_db_key", { request });
}

export async function deleteAccountDbKey(
  request: DeleteAccountKeyRequest = {}
): Promise<DeleteAccountKeyResult> {
  return invoke<DeleteAccountKeyResult>("delete_account_db_key", { request });
}

export async function openOfflineSession(
  request: OfflineAccountRequest = {}
): Promise<OfflineSessionSummary> {
  return invoke<OfflineSessionSummary>("open_offline_session", { request });
}

export async function listContacts(
  request: ListContactsRequest = {}
): Promise<ContactSummary[]> {
  return invoke<ContactSummary[]>("list_contacts", { request });
}

export async function listSessions(
  request: ListSessionsRequest = {}
): Promise<ChatSessionSummary[]> {
  return invoke<ChatSessionSummary[]>("list_sessions", { request });
}

export async function listMessages(
  request: ListMessagesRequest
): Promise<ChatMessageItem[]> {
  return invoke<ChatMessageItem[]>("list_messages", { request });
}

export async function listMoments(
  request: ListMomentsRequest = {}
): Promise<MomentsPage> {
  return invoke<MomentsPage>("list_moments", { request });
}

export async function deriveImageKeys(
  request: DeriveImageKeysRequest = {}
): Promise<DeriveImageKeysResult> {
  return invoke<DeriveImageKeysResult>("derive_image_keys", { request });
}

export async function decryptImageFile(
  request: DecryptImageRequest
): Promise<DecryptImageResult> {
  return invoke<DecryptImageResult>("decrypt_image_file", { request });
}
