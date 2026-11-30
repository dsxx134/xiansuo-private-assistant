import type { RuntimeReadinessState, VersionGateLevel } from "../lib/ipc";

export type NavSection = "overview" | "chats" | "moments" | "export";

export type PlatformTarget = "windows" | "macos";

export type DataSourceMode = "live" | "demo";

export type ChatKind = "friend" | "group";

export interface ChatQuote {
  sender: string;
  snippet: string;
}

export interface ChatImageAttachment {
  id: string;
  title: string;
  caption: string;
  dataUri: string;
}

export interface ChatMessage {
  id: string;
  senderRole: "me" | "peer";
  senderName: string;
  timeLabel: string;
  content: string;
  quote?: ChatQuote;
  image?: ChatImageAttachment;
}

export interface ChatSession {
  id: string;
  name: string;
  subtitle: string;
  kind: ChatKind;
  tag: string;
  avatarInitials: string;
  avatarGradient: string;
  messageCount: number;
  lastTime: string;
  lastPreview: string;
  recommendedForExport: boolean;
  memberCount?: number;
  messages: ChatMessage[];
}

export type MomentMediaSource = "local_cache" | "cloud_fallback" | "unavailable";

export interface MomentMediaItem {
  id: string;
  title: string;
  caption: string;
  source: MomentMediaSource;
  dataUri?: string;
  unavailableReason?: string;
}

export interface MomentComment {
  id: string;
  author: string;
  replyTo?: string;
  text: string;
}

export interface MomentPost {
  id: string;
  authorId: string;
  authorName: string;
  authorRole: "me" | "friend";
  avatarInitials: string;
  avatarGradient: string;
  dateIso: string;
  timeLabel: string;
  location?: string;
  content: string;
  tags: string[];
  media: MomentMediaItem[];
  likes: string[];
  comments: MomentComment[];
}

export interface DemoAccountSummary {
  displayName: string;
  syntheticId: string;
  wechatVersion: string;
  platform: PlatformTarget;
  dataDirHint: string;
  totalContacts: number;
  totalGroups: number;
  totalMessages: number;
  totalMoments: number;
  myMomentsCount: number;
  lastSyncedLabel: string;
}

export interface LightboxImageItem {
  id: string;
  title: string;
  caption: string;
  dataUri: string;
  sourceLabel: string;
}

export type ExportMode = "full" | "weekly_incremental";

export type ExportJobStatus = "idle" | "running" | "completed" | "cancelled";

export interface DemoRuntimeScenario {
  platform: PlatformTarget;
  state: RuntimeReadinessState;
  versionSubMode: Extract<VersionGateLevel, "red" | "yellow">;
  yellowRiskAcknowledged: boolean;
  dataDirExists: boolean;
  fullDiskAccessGranted: boolean;
  wechatVersion: string;
  keyInput: string;
}
