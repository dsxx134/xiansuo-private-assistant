import { useMemo, useState } from "react";
import * as Checkbox from "@radix-ui/react-checkbox";
import {
  ArrowRight,
  Calendar,
  Check,
  Heart,
  ImageOff,
  Lock,
  MapPin,
  MessageCircle,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  User,
  ZoomIn,
} from "lucide-react";
import type { RuntimeReadinessState } from "../lib/ipc";
import type {
  ChatSession,
  LightboxImageItem,
  MomentMediaItem,
  MomentPost,
  NavSection,
} from "../types/assistant";

interface MomentsViewProps {
  demoMode: boolean;
  currentState: RuntimeReadinessState;
  moments: MomentPost[];
  chats: ChatSession[];
  selectedChatIds: Set<string>;
  selectedMomentIds: Set<string>;
  onToggleSelectMoment: (id: string) => void;
  onToggleSelectChat: (id: string) => void;
  onOpenLightbox: (items: LightboxImageItem[], index: number) => void;
  onNavigate: (tab: NavSection) => void;
  onEnableDemoMode: () => void;
}

type MomentScope = "mine" | "all" | "friend";

function getGridClass(count: number): string {
  if (count === 1) return "grid-cols-1 max-w-[300px]";
  if (count === 2 || count === 4) return "grid-cols-2 max-w-[340px]";
  return "grid-cols-3 max-w-[396px]";
}

function getSourceLabel(source: MomentMediaItem["source"]): string {
  if (source === "local_cache") return "本地缓存原图";
  if (source === "cloud_fallback") return "云端兜底原图";
  return "已失效占位";
}

export function MomentsView({
  demoMode,
  currentState,
  moments,
  chats,
  selectedChatIds,
  selectedMomentIds,
  onToggleSelectMoment,
  onToggleSelectChat,
  onOpenLightbox,
  onNavigate,
  onEnableDemoMode,
}: MomentsViewProps) {
  const [scope, setScope] = useState<MomentScope>("mine");
  const [selectedFriendId, setSelectedFriendId] = useState<string>("");
  const [startDate, setStartDate] = useState<string>("2026-09-01");
  const [endDate, setEndDate] = useState<string>("2026-11-30");

  const canBrowse = demoMode || currentState === "ready";

  const friendAuthors = useMemo(() => {
    const map = new Map<string, string>();
    for (const post of moments) {
      if (post.authorRole === "friend") {
        map.set(post.authorId, post.authorName);
      }
    }
    return Array.from(map.entries()).map(([id, name]) => ({ id, name }));
  }, [moments]);

  const effectiveFriendId = selectedFriendId || friendAuthors[0]?.id || "";

  const filteredMoments = useMemo(() => {
    return moments.filter((post) => {
      if (scope === "mine" && post.authorRole !== "me") return false;
      if (scope === "friend" && post.authorId !== effectiveFriendId) return false;
      if (startDate && post.dateIso < startDate) return false;
      if (endDate && post.dateIso > endDate) return false;
      return true;
    });
  }, [effectiveFriendId, endDate, moments, scope, startDate]);

  const selectedMomentsImageCount = useMemo(() => {
    return moments
      .filter((m) => selectedMomentIds.has(m.id))
      .reduce(
        (acc, m) => acc + m.media.filter((item) => item.source !== "unavailable").length,
        0
      );
  }, [moments, selectedMomentIds]);

  const handleOpenPostMedia = (post: MomentPost, clickedMediaId: string) => {
    const available = post.media.filter(
      (item): item is MomentMediaItem & { dataUri: string } =>
        item.source !== "unavailable" && Boolean(item.dataUri)
    );
    const targetIdx = available.findIndex((item) => item.id === clickedMediaId);
    if (targetIdx < 0) return;

    onOpenLightbox(
      available.map((item) => ({
        id: item.id,
        title: item.title,
        caption: `${post.authorName} · ${item.caption}`,
        dataUri: item.dataUri,
        sourceLabel: getSourceLabel(item.source),
      })),
      targetIdx
    );
  };

  if (!canBrowse) {
    return (
      <div className="mx-auto flex max-w-2xl flex-col items-center justify-center py-16 text-center">
        <div className="xpa-glass-strong w-full rounded-3xl p-8">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-amber-500/15 text-amber-600 dark:text-amber-400">
            <Lock className="h-6 w-6" />
          </div>
          <h2 className="mt-4 text-lg font-bold">完成只读连接后即可预览朋友圈九宫格</h2>
          <p className="mt-2 text-xs leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
            当前尚未连接本地微信库（{currentState}）。请先在「概览」完成权限与密钥配置，或切换脱敏演示模式预览九宫格原图体验。
          </p>
          <div className="mt-5 flex justify-center gap-2.5">
            <button
              type="button"
              onClick={() => onNavigate("overview")}
              className="rounded-xl bg-teal-600 px-4 py-2 text-xs font-semibold text-white hover:bg-teal-700"
            >
              返回概览引导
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
    <div className="mx-auto max-w-[1120px] space-y-4">
      {/* 顶部标题与范围/日期筛选栏 */}
      <header className="xpa-glass-strong rounded-2xl p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-bold tracking-tight">朋友圈九宫格预览与资产筛选</h2>
            <p className="mt-0.5 text-xs" style={{ color: "var(--xpa-muted)" }}>
              本地缓存原图优先无损还原，缺失旧图诚实标注并记入 manifest；点击任意图片可进入高清灯箱。
            </p>
          </div>

          <div
            role="group"
            aria-label="朋友圈范围切换"
            className="inline-flex items-center rounded-xl border p-0.5 text-xs"
            style={{
              backgroundColor: "var(--xpa-surface-subtle)",
              borderColor: "var(--xpa-border)",
            }}
          >
            {(
              [
                { value: "mine", label: "我的朋友圈" },
                { value: "all", label: "全部朋友圈" },
                { value: "friend", label: "指定好友" },
              ] as Array<{ value: MomentScope; label: string }>
            ).map((opt) => (
              <button
                key={opt.value}
                type="button"
                onClick={() => setScope(opt.value)}
                className={`rounded-lg px-3 py-1.5 font-semibold transition ${
                  scope === opt.value
                    ? "bg-teal-600 text-white shadow-sm"
                    : "text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        <div
          className="mt-3 flex flex-wrap items-center justify-between gap-3 border-t pt-3"
          style={{ borderColor: "var(--xpa-border)" }}
        >
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span
              className="inline-flex items-center gap-1 font-medium"
              style={{ color: "var(--xpa-muted)" }}
            >
              <Calendar className="h-3.5 w-3.5" />
              日期区间：
            </span>
            <input
              type="date"
              aria-label="开始日期"
              value={startDate}
              onChange={(e) => setStartDate(e.target.value)}
              className="rounded-lg border px-2.5 py-1 text-xs tabular-nums outline-none focus:border-teal-500"
              style={{
                backgroundColor: "var(--xpa-surface-subtle)",
                borderColor: "var(--xpa-border)",
              }}
            />
            <span style={{ color: "var(--xpa-muted)" }}>至</span>
            <input
              type="date"
              aria-label="结束日期"
              value={endDate}
              onChange={(e) => setEndDate(e.target.value)}
              className="rounded-lg border px-2.5 py-1 text-xs tabular-nums outline-none focus:border-teal-500"
              style={{
                backgroundColor: "var(--xpa-surface-subtle)",
                borderColor: "var(--xpa-border)",
              }}
            />
            <button
              type="button"
              onClick={() => {
                setStartDate("2026-09-01");
                setEndDate("2026-11-30");
              }}
              className="inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium transition hover:border-teal-500/40"
              style={{ borderColor: "var(--xpa-border)" }}
            >
              <RotateCcw className="h-3 w-3" />
              重置
            </button>
          </div>

          {scope === "friend" && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span
                className="inline-flex items-center gap-1 text-[11px]"
                style={{ color: "var(--xpa-muted)" }}
              >
                <User className="h-3.5 w-3.5" />
                指定好友：
              </span>
              {friendAuthors.map((author) => (
                <button
                  key={author.id}
                  type="button"
                  onClick={() => setSelectedFriendId(author.id)}
                  className={`rounded-full border px-2.5 py-1 text-[11px] font-semibold transition ${
                    effectiveFriendId === author.id
                      ? "border-teal-500 bg-teal-600/15 text-teal-700 dark:text-teal-300"
                      : "hover:border-teal-500/40"
                  }`}
                  style={{
                    borderColor:
                      effectiveFriendId === author.id ? undefined : "var(--xpa-border)",
                  }}
                >
                  {author.name}
                </button>
              ))}
            </div>
          )}
        </div>
      </header>

      {/* 主体：左 8 列朋友圈九宫格流 + 右 4 列导出筛选速览（联动聊天与朋友圈） */}
      <div className="grid gap-4 md:grid-cols-12">
        <div className="space-y-4 md:col-span-8">
          {filteredMoments.length === 0 ? (
            <div className="xpa-glass-strong rounded-2xl p-10 text-center">
              <p className="text-sm font-semibold">当前筛选区间暂无朋友圈动态</p>
              <p className="mt-1 text-xs" style={{ color: "var(--xpa-muted)" }}>
                可放宽起止日期或切换到「全部朋友圈」查看完整资产。
              </p>
              <button
                type="button"
                onClick={() => {
                  setScope("all");
                  setStartDate("2026-09-01");
                  setEndDate("2026-11-30");
                }}
                className="mt-4 rounded-xl bg-teal-600 px-4 py-2 text-xs font-semibold text-white"
              >
                显示全部演示动态
              </button>
            </div>
          ) : (
            filteredMoments.map((post) => {
              const isSelected = selectedMomentIds.has(post.id);
              return (
                <article key={post.id} className="xpa-glass-strong rounded-2xl p-4 sm:p-5">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <div
                        className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-2xl bg-gradient-to-br text-xs font-bold text-white shadow-sm ${post.avatarGradient}`}
                      >
                        {post.avatarInitials}
                      </div>
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="text-sm font-bold">{post.authorName}</h3>
                          {post.authorRole === "me" && (
                            <span className="rounded-full bg-teal-600/12 px-2 py-0.5 text-[10px] font-semibold text-teal-700 dark:text-teal-300">
                              我的动态
                            </span>
                          )}
                        </div>
                        <div
                          className="mt-0.5 flex flex-wrap items-center gap-2.5 text-[11px]"
                          style={{ color: "var(--xpa-muted)" }}
                        >
                          <span className="tabular-nums">{post.timeLabel}</span>
                          {post.location && (
                            <span className="inline-flex items-center gap-0.5">
                              <MapPin className="h-3 w-3" />
                              {post.location}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>

                    <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl border px-2.5 py-1.5 text-[11px] font-medium transition hover:border-teal-500/40"
                      style={{
                        backgroundColor: isSelected ? "var(--xpa-accent-soft)" : "var(--xpa-surface-subtle)",
                        borderColor: isSelected ? "rgba(15, 118, 110, 0.35)" : "var(--xpa-border)",
                      }}
                    >
                      <Checkbox.Root
                        aria-label={`勾选导出朋友圈：${post.timeLabel}`}
                        checked={isSelected}
                        onCheckedChange={() => onToggleSelectMoment(post.id)}
                        className="flex h-3.5 w-3.5 items-center justify-center rounded border border-slate-400/70 bg-white text-white data-[state=checked]:border-teal-600 data-[state=checked]:bg-teal-600 dark:bg-slate-900"
                      >
                        <Checkbox.Indicator>
                          <Check className="h-2.5 w-2.5" />
                        </Checkbox.Indicator>
                      </Checkbox.Root>
                      <span>{isSelected ? "已选导出" : "选入导出"}</span>
                    </label>
                  </div>

                  <p className="mt-3 text-[13px] leading-relaxed">{post.content}</p>

                  {post.tags.length > 0 && (
                    <div className="mt-2.5 flex flex-wrap gap-1.5">
                      {post.tags.map((tag) => (
                        <span
                          key={tag}
                          className="rounded-md bg-slate-900/5 px-2 py-0.5 text-[11px] font-medium dark:bg-white/8"
                          style={{ color: "var(--xpa-muted)" }}
                        >
                          #{tag}
                        </span>
                      ))}
                    </div>
                  )}

                  {/* 九宫格原图与诚实缺失占位 */}
                  {post.media.length > 0 && (
                    <div className={`mt-3.5 grid gap-2 ${getGridClass(post.media.length)}`}>
                      {post.media.map((media) => {
                        if (media.source === "unavailable" || !media.dataUri) {
                          return (
                            <div
                              key={media.id}
                              data-testid="unavailable-media-placeholder"
                              className="flex aspect-square flex-col items-center justify-center rounded-xl border border-dashed border-amber-500/50 bg-amber-500/8 p-3 text-center"
                            >
                              <ImageOff className="h-5 w-5 text-amber-600 dark:text-amber-400" />
                              <span className="mt-1.5 text-[11px] font-semibold text-amber-800 dark:text-amber-300">
                                {media.unavailableReason ?? "本地未缓存且原链接已失效"}
                              </span>
                              <span
                                className="mt-0.5 text-[10px]"
                                style={{ color: "var(--xpa-muted)" }}
                              >
                                已如实记录至导出清单
                              </span>
                            </div>
                          );
                        }

                        return (
                          <button
                            key={media.id}
                            type="button"
                            onClick={() => handleOpenPostMedia(post, media.id)}
                            aria-label={`查看大图：${media.title}`}
                            className="group relative aspect-square overflow-hidden rounded-xl border text-left outline-none focus:ring-2 focus:ring-teal-500"
                            style={{ borderColor: "var(--xpa-border)" }}
                          >
                            <img
                              src={media.dataUri}
                              alt={media.title}
                              className="h-full w-full object-cover transition duration-300 group-hover:scale-105"
                            />
                            <span className="pointer-events-none absolute right-1.5 top-1.5 inline-flex items-center gap-0.5 rounded-md bg-slate-950/60 px-1.5 py-0.5 text-[9px] font-medium text-white backdrop-blur-sm">
                              {media.source === "local_cache" ? "本地原图" : "云端原图"}
                            </span>
                            <span className="pointer-events-none absolute bottom-1.5 right-1.5 flex h-5 w-5 items-center justify-center rounded-full bg-slate-950/65 text-white opacity-0 transition group-hover:opacity-100">
                              <ZoomIn className="h-3 w-3" />
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}

                  {/* 点赞与评论互动区 */}
                  {(post.likes.length > 0 || post.comments.length > 0) && (
                    <div
                      className="mt-3.5 space-y-2 rounded-xl border p-3 text-xs"
                      style={{
                        backgroundColor: "var(--xpa-surface-subtle)",
                        borderColor: "var(--xpa-border)",
                      }}
                    >
                      {post.likes.length > 0 && (
                        <div className="flex items-start gap-2 text-[11px]">
                          <Heart className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-500" />
                          <span style={{ color: "var(--xpa-text-secondary)" }}>
                            {post.likes.join("、")}
                          </span>
                        </div>
                      )}
                      {post.comments.length > 0 && (
                        <div className="space-y-1 border-t pt-2" style={{ borderColor: "var(--xpa-border)" }}>
                          {post.comments.map((comment) => (
                            <div key={comment.id} className="flex items-start gap-2 text-[11px]">
                              <MessageCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-teal-600 dark:text-teal-400" />
                              <p className="leading-relaxed">
                                <span className="font-semibold">{comment.author}</span>
                                {comment.replyTo && (
                                  <span style={{ color: "var(--xpa-muted)" }}>
                                    {" "}
                                    回复 <strong className="font-medium">{comment.replyTo}</strong>
                                  </span>
                                )}
                                ：{comment.text}
                              </p>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </article>
              );
            })
          )}
        </div>

        {/* 右侧：聊天记录勾选 + 导出清单速览卡（让用户一眼核对双资产后直奔导出） */}
        <aside className="space-y-4 md:col-span-4">
          <section className="xpa-glass-strong sticky top-0 rounded-2xl p-4">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-bold">待导出资产清单</h3>
              <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/12 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                <ShieldCheck className="h-3 w-3" />
                离线直出
              </span>
            </div>

            <div className="mt-3 grid grid-cols-2 gap-2.5 text-xs">
              <div
                className="rounded-xl border p-3"
                style={{
                  backgroundColor: "var(--xpa-surface-subtle)",
                  borderColor: "var(--xpa-border)",
                }}
              >
                <div className="text-[11px]" style={{ color: "var(--xpa-muted)" }}>
                  已选朋友圈
                </div>
                <div className="mt-1 text-lg font-bold tabular-nums">
                  {selectedMomentIds.size} 条
                </div>
                <div className="text-[10px]" style={{ color: "var(--xpa-muted)" }}>
                  含 {selectedMomentsImageCount} 张高清原图
                </div>
              </div>

              <div
                className="rounded-xl border p-3"
                style={{
                  backgroundColor: "var(--xpa-surface-subtle)",
                  borderColor: "var(--xpa-border)",
                }}
              >
                <div className="text-[11px]" style={{ color: "var(--xpa-muted)" }}>
                  已选聊天会话
                </div>
                <div className="mt-1 text-lg font-bold tabular-nums">
                  {selectedChatIds.size} 个
                </div>
                <div className="text-[10px]" style={{ color: "var(--xpa-muted)" }}>
                  精选单聊防误选
                </div>
              </div>
            </div>

            <div className="mt-4">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold">已选聊天对象速览</span>
                <button
                  type="button"
                  onClick={() => onNavigate("chats")}
                  className="text-[11px] font-medium text-teal-700 hover:underline dark:text-teal-300"
                >
                  去聊天栏调整
                </button>
              </div>
              <ul className="mt-2 space-y-1.5">
                {chats.slice(0, 4).map((chat) => {
                  const checked = selectedChatIds.has(chat.id);
                  return (
                    <li
                      key={chat.id}
                      className="flex items-center justify-between gap-2 rounded-xl border px-2.5 py-2 text-xs"
                      style={{
                        backgroundColor: "var(--xpa-surface-subtle)",
                        borderColor: "var(--xpa-border)",
                      }}
                    >
                      <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2">
                        <Checkbox.Root
                          aria-label={`快捷勾选会话：${chat.name}`}
                          checked={checked}
                          onCheckedChange={() => onToggleSelectChat(chat.id)}
                          className="flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded border border-slate-400/70 bg-white text-white data-[state=checked]:border-teal-600 data-[state=checked]:bg-teal-600 dark:bg-slate-900"
                        >
                          <Checkbox.Indicator>
                            <Check className="h-2.5 w-2.5" />
                          </Checkbox.Indicator>
                        </Checkbox.Root>
                        <span className="truncate font-medium">{chat.name}</span>
                      </label>
                      <span
                        className="shrink-0 text-[10px] tabular-nums"
                        style={{ color: "var(--xpa-muted)" }}
                      >
                        {chat.messageCount}条
                      </span>
                    </li>
                  );
                })}
              </ul>
            </div>

            <div
              className="mt-4 rounded-xl border p-3 text-[11px]"
              style={{
                backgroundColor: "var(--xpa-surface-subtle)",
                borderColor: "var(--xpa-border)",
              }}
            >
              <div className="font-semibold">目标 WorkBuddy 目录</div>
              <div className="mt-1 font-mono text-[10px] text-teal-700 dark:text-teal-300">
                ~/我的AI私域系统/01_原始微信资产/
              </div>
            </div>

            <button
              type="button"
              onClick={() => onNavigate("export")}
              className="mt-4 flex w-full items-center justify-center gap-1.5 rounded-xl bg-teal-600 px-4 py-2.5 text-xs font-semibold text-white shadow-md shadow-teal-600/20 transition hover:bg-teal-700"
            >
              前往导出任务（一键生成资产包）
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </section>
        </aside>
      </div>
    </div>
  );
}
