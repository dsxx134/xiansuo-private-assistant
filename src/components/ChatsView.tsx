import { useMemo, useState } from "react";
import * as Checkbox from "@radix-ui/react-checkbox";
import {
  ArrowRight,
  Check,
  Image as ImageIcon,
  Lock,
  MessageSquareText,
  Search,
  ShieldCheck,
  Sparkles,
  Users,
  X,
} from "lucide-react";
import type { RuntimeReadinessState } from "../lib/ipc";
import type {
  ChatKind,
  ChatSession,
  LightboxImageItem,
  NavSection,
} from "../types/assistant";

interface ChatsViewProps {
  demoMode: boolean;
  currentState: RuntimeReadinessState;
  sessions: ChatSession[];
  selectedChatIds: Set<string>;
  onToggleSelectChat: (id: string) => void;
  onSelectRecommendedChats: () => void;
  onClearSelectedChats: () => void;
  onOpenLightbox: (items: LightboxImageItem[], index: number) => void;
  onNavigate: (tab: NavSection) => void;
  onEnableDemoMode: () => void;
}

type KindFilter = "all" | ChatKind;

export function ChatsView({
  demoMode,
  currentState,
  sessions,
  selectedChatIds,
  onToggleSelectChat,
  onSelectRecommendedChats,
  onClearSelectedChats,
  onOpenLightbox,
  onNavigate,
  onEnableDemoMode,
}: ChatsViewProps) {
  const [searchQuery, setSearchQuery] = useState("");
  const [kindFilter, setKindFilter] = useState<KindFilter>("all");
  const [activeSessionId, setActiveSessionId] = useState<string>(sessions[0]?.id ?? "");

  const canBrowse = demoMode || currentState === "ready";

  const filteredSessions = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return sessions.filter((session) => {
      if (kindFilter !== "all" && session.kind !== kindFilter) {
        return false;
      }
      if (!q) return true;
      const inMeta =
        session.name.toLowerCase().includes(q) ||
        session.tag.toLowerCase().includes(q) ||
        session.subtitle.toLowerCase().includes(q) ||
        session.lastPreview.toLowerCase().includes(q);
      if (inMeta) return true;
      return session.messages.some((m) => m.content.toLowerCase().includes(q));
    });
  }, [kindFilter, searchQuery, sessions]);

  const activeSession = useMemo(() => {
    if (filteredSessions.length === 0) {
      return null;
    }
    return (
      filteredSessions.find((s) => s.id === activeSessionId) ??
      filteredSessions[0] ??
      null
    );
  }, [activeSessionId, filteredSessions]);

  if (!canBrowse) {
    return (
      <div className="mx-auto flex max-w-2xl flex-col items-center justify-center py-16 text-center">
        <div className="xpa-glass-strong w-full rounded-3xl p-8">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-amber-500/15 text-amber-600 dark:text-amber-400">
            <Lock className="h-6 w-6" />
          </div>
          <h2 className="mt-4 text-lg font-bold">完成只读连接后即可浏览聊天记录</h2>
          <p className="mt-2 text-xs leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
            当前处于未就绪状态（{currentState}），请在「概览」页完成环境权限检测与只读密钥配置，或先开启脱敏演示模式预览界面。
          </p>
          <div className="mt-5 flex justify-center gap-2.5">
            <button
              type="button"
              onClick={() => onNavigate("overview")}
              className="rounded-xl bg-teal-600 px-4 py-2 text-xs font-semibold text-white hover:bg-teal-700"
            >
              返回概览完成引导
            </button>
            <button
              type="button"
              onClick={onEnableDemoMode}
              className="inline-flex items-center gap-1.5 rounded-xl border px-4 py-2 text-xs font-medium"
              style={{
                backgroundColor: "var(--xpa-surface-strong)",
                borderColor: "var(--xpa-border)",
              }}
            >
              <Sparkles className="h-3.5 w-3.5 text-teal-600 dark:text-teal-400" />
              开启演示脱敏数据
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto flex h-full max-w-[1100px] flex-col gap-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold tracking-tight">聊天记录筛选与预览</h2>
          <p className="mt-0.5 text-xs" style={{ color: "var(--xpa-muted)" }}>
            按需精选高价值单聊或群聊导出给 WorkBuddy；默认仅勾选推荐单聊，防误选全量私密会话。
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-teal-500/30 bg-teal-500/10 px-3 py-1 text-xs font-semibold text-teal-700 dark:text-teal-300">
            <ShieldCheck className="h-3.5 w-3.5" />
            已选 {selectedChatIds.size} 个导出会话
          </span>
          <button
            type="button"
            onClick={() => onNavigate("export")}
            className="inline-flex items-center gap-1.5 rounded-xl bg-teal-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm shadow-teal-600/20 transition hover:bg-teal-700"
          >
            前往导出任务
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </header>

      <div className="grid min-h-0 flex-1 gap-4 md:grid-cols-12">
        {/* 左栏：好友与群聊多选检索列表 */}
        <section className="xpa-glass-strong flex min-h-[460px] flex-col overflow-hidden rounded-2xl md:col-span-5">
          <div className="space-y-3 border-b p-3.5" style={{ borderColor: "var(--xpa-border)" }}>
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2"
                style={{ color: "var(--xpa-muted)" }}
              />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="搜索好友备注、标签、群名或对话关键词…"
                aria-label="搜索好友与群聊"
                className="w-full rounded-xl border py-2 pl-9 pr-8 text-xs outline-none transition focus:border-teal-500"
                style={{
                  backgroundColor: "var(--xpa-surface-subtle)",
                  borderColor: "var(--xpa-border)",
                }}
              />
              {searchQuery && (
                <button
                  type="button"
                  aria-label="清除搜索"
                  onClick={() => setSearchQuery("")}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-full p-0.5 hover:bg-slate-900/10 dark:hover:bg-white/10"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            <div className="flex items-center justify-between gap-2">
              <div className="inline-flex items-center gap-1">
                {(
                  [
                    { key: "all", label: "全部" },
                    { key: "friend", label: "好友单聊" },
                    { key: "group", label: "群聊" },
                  ] as Array<{ key: KindFilter; label: string }>
                ).map((item) => (
                  <button
                    key={item.key}
                    type="button"
                    onClick={() => setKindFilter(item.key)}
                    className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition ${
                      kindFilter === item.key
                        ? "bg-teal-600 text-white"
                        : "hover:bg-slate-900/5 dark:hover:bg-white/8"
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-1.5 text-[11px]">
                <button
                  type="button"
                  onClick={onSelectRecommendedChats}
                  className="font-medium text-teal-700 hover:underline dark:text-teal-300"
                >
                  选推荐单聊
                </button>
                <span style={{ color: "var(--xpa-muted)" }}>·</span>
                <button
                  type="button"
                  onClick={onClearSelectedChats}
                  className="hover:underline"
                  style={{ color: "var(--xpa-muted)" }}
                >
                  清空
                </button>
              </div>
            </div>

            <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/8 px-3 py-2 text-[11px] text-emerald-800 dark:text-emerald-300">
              防误选保护：默认仅勾选精选高价值单聊，群聊与私密会话需你主动勾选才会纳入导出。
            </div>
          </div>

          <div className="xpa-scroll flex-1 divide-y divide-slate-900/6 overflow-y-auto dark:divide-white/8">
            {filteredSessions.length === 0 ? (
              <div className="flex flex-col items-center justify-center px-4 py-12 text-center">
                <MessageSquareText className="h-8 w-8 opacity-40" />
                <p className="mt-2 text-xs font-medium">没有匹配「{searchQuery}」的好友或群聊</p>
                <button
                  type="button"
                  onClick={() => {
                    setSearchQuery("");
                    setKindFilter("all");
                  }}
                  className="mt-3 rounded-lg border px-3 py-1.5 text-xs font-medium"
                  style={{ borderColor: "var(--xpa-border)" }}
                >
                  重置筛选条件
                </button>
              </div>
            ) : (
              filteredSessions.map((session) => {
                const isSelected = selectedChatIds.has(session.id);
                const isActive = activeSession?.id === session.id;
                return (
                  <div
                    key={session.id}
                    className={`flex items-start gap-2.5 px-3.5 py-3 transition-colors ${
                      isActive
                        ? "bg-teal-600/10 dark:bg-teal-400/12"
                        : "hover:bg-slate-900/[0.03] dark:hover:bg-white/[0.04]"
                    }`}
                  >
                    <Checkbox.Root
                      aria-label={`勾选导出会话：${session.name}`}
                      checked={isSelected}
                      onCheckedChange={() => onToggleSelectChat(session.id)}
                      className="mt-1 flex h-4 w-4 shrink-0 items-center justify-center rounded border border-slate-400/70 bg-white text-white transition data-[state=checked]:border-teal-600 data-[state=checked]:bg-teal-600 dark:border-slate-500 dark:bg-slate-900"
                    >
                      <Checkbox.Indicator>
                        <Check className="h-3 w-3" />
                      </Checkbox.Indicator>
                    </Checkbox.Root>

                    <button
                      type="button"
                      onClick={() => setActiveSessionId(session.id)}
                      className="flex min-w-0 flex-1 items-start gap-2.5 text-left outline-none"
                    >
                      <div
                        className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br text-xs font-bold text-white shadow-sm ${session.avatarGradient}`}
                      >
                        {session.avatarInitials}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-xs font-semibold">{session.name}</span>
                          <span
                            className="shrink-0 text-[10px] tabular-nums"
                            style={{ color: "var(--xpa-muted)" }}
                          >
                            {session.lastTime}
                          </span>
                        </div>
                        <div className="mt-1 flex items-center gap-1.5">
                          <span className="inline-flex items-center gap-0.5 rounded bg-slate-900/6 px-1.5 py-0.5 text-[10px] font-medium dark:bg-white/10">
                            {session.kind === "group" && <Users className="h-2.5 w-2.5" />}
                            {session.tag}
                          </span>
                          <span
                            className="text-[10px] tabular-nums"
                            style={{ color: "var(--xpa-muted)" }}
                          >
                            {session.messageCount} 条消息
                          </span>
                        </div>
                        <p
                          className="mt-1 truncate text-[11px]"
                          style={{ color: "var(--xpa-muted)" }}
                        >
                          {session.lastPreview}
                        </p>
                      </div>
                    </button>
                  </div>
                );
              })
            )}
          </div>
        </section>

        {/* 右栏：单聊/群聊气泡对话预览 */}
        <section className="xpa-glass-strong flex min-h-[460px] flex-col overflow-hidden rounded-2xl md:col-span-7">
          {activeSession ? (
            <>
              <div
                className="flex flex-wrap items-center justify-between gap-3 border-b px-5 py-3.5"
                style={{ borderColor: "var(--xpa-border)" }}
              >
                <div className="flex items-center gap-3">
                  <div
                    className={`flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br text-xs font-bold text-white ${activeSession.avatarGradient}`}
                  >
                    {activeSession.avatarInitials}
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="text-sm font-bold">{activeSession.name}</h3>
                      <span className="rounded-md bg-slate-900/6 px-1.5 py-0.5 text-[10px] font-medium dark:bg-white/10">
                        {activeSession.kind === "group"
                          ? `群聊 · ${activeSession.memberCount ?? 0} 人`
                          : "个人单聊"}
                      </span>
                    </div>
                    <p className="text-[11px]" style={{ color: "var(--xpa-muted)" }}>
                      {activeSession.subtitle} · 导出时将自动保留 [我] / [对方] 角色标签与时间戳
                    </p>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => onToggleSelectChat(activeSession.id)}
                  className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                    selectedChatIds.has(activeSession.id)
                      ? "border-teal-500/40 bg-teal-500/12 text-teal-700 dark:text-teal-300"
                      : "hover:border-teal-500/40"
                  }`}
                  style={{
                    borderColor: selectedChatIds.has(activeSession.id)
                      ? undefined
                      : "var(--xpa-border)",
                  }}
                >
                  {selectedChatIds.has(activeSession.id) ? (
                    <>
                      <Check className="h-3.5 w-3.5" />
                      已加入导出清单
                    </>
                  ) : (
                    "加入导出清单"
                  )}
                </button>
              </div>

              <div className="xpa-scroll flex-1 space-y-4 overflow-y-auto p-5">
                {activeSession.messages.map((msg) => {
                  const isMe = msg.senderRole === "me";
                  return (
                    <div
                      key={msg.id}
                      className={`flex flex-col ${isMe ? "items-end" : "items-start"}`}
                    >
                      <div
                        className="mb-1 flex items-center gap-1.5 text-[11px]"
                        style={{ color: "var(--xpa-muted)" }}
                      >
                        <span
                          className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                            isMe
                              ? "bg-teal-600/15 text-teal-700 dark:text-teal-300"
                              : "bg-slate-900/6 text-slate-600 dark:bg-white/10 dark:text-slate-300"
                          }`}
                        >
                          {isMe ? "[我]" : "[对方]"}
                        </span>
                        <span className="font-medium">{msg.senderName}</span>
                        <span className="tabular-nums">{msg.timeLabel}</span>
                      </div>

                      <div
                        className={`max-w-[84%] rounded-2xl px-4 py-3 text-xs leading-relaxed shadow-sm ${
                          isMe ? "rounded-tr-md text-white" : "rounded-tl-md border"
                        }`}
                        style={
                          isMe
                            ? { backgroundImage: "var(--xpa-bubble-me)" }
                            : {
                                backgroundColor: "var(--xpa-bubble-peer)",
                                borderColor: "var(--xpa-border)",
                              }
                        }
                      >
                        {msg.quote && (
                          <div
                            className={`mb-2 rounded-xl border-l-2 px-2.5 py-1.5 text-[11px] ${
                              isMe
                                ? "border-white/60 bg-white/15 text-teal-50"
                                : "border-teal-500/70 bg-slate-900/5 text-slate-600 dark:bg-white/5 dark:text-slate-300"
                            }`}
                          >
                            <div className="font-semibold opacity-90">
                              引用 {msg.quote.sender}：
                            </div>
                            <div className="mt-0.5 truncate">{msg.quote.snippet}</div>
                          </div>
                        )}

                        <p className="whitespace-pre-wrap">{msg.content}</p>

                        {msg.image && (
                          <button
                            type="button"
                            onClick={() =>
                              onOpenLightbox(
                                [
                                  {
                                    id: msg.image!.id,
                                    title: msg.image!.title,
                                    caption: msg.image!.caption,
                                    dataUri: msg.image!.dataUri,
                                    sourceLabel: "聊天原图本地缓存预览",
                                  },
                                ],
                                0
                              )
                            }
                            className="group relative mt-2.5 block overflow-hidden rounded-xl border border-black/10 text-left"
                          >
                            <img
                              src={msg.image.dataUri}
                              alt={msg.image.title}
                              className="h-44 w-44 object-cover transition duration-300 group-hover:scale-[1.03]"
                            />
                            <span className="absolute right-2 top-2 inline-flex items-center gap-1 rounded-full bg-slate-950/65 px-2 py-0.5 text-[10px] font-medium text-white backdrop-blur-sm">
                              <ImageIcon className="h-3 w-3" />
                              放大
                            </span>
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </>
          ) : (
            <div className="flex flex-1 items-center justify-center p-8 text-xs opacity-70">
              从左侧选择任意会话即可离线预览聊天记录
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
