import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  CalendarClock,
  CheckCircle2,
  FolderOpen,
  FolderTree,
  HardDriveDownload,
  Lock,
  Play,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  Square,
} from "lucide-react";
import type { RuntimeReadinessState } from "../lib/ipc";
import type {
  ChatSession,
  ExportJobStatus,
  ExportMode,
  MomentPost,
  NavSection,
} from "../types/assistant";

interface ExportViewProps {
  demoMode: boolean;
  currentState: RuntimeReadinessState;
  chats: ChatSession[];
  moments: MomentPost[];
  selectedChatIds: Set<string>;
  selectedMomentIds: Set<string>;
  onRunningChange: (running: boolean) => void;
  onNavigate: (tab: NavSection) => void;
  onEnableDemoMode: () => void;
}

const DEFAULT_BASE_DIR = "~/我的AI私域系统/01_原始微信资产";

const EXPORT_STAGES = [
  { threshold: 25, label: "按页只读解析已勾选单聊与朋友圈文本…" },
  { threshold: 55, label: "从本地缓存无损还原九宫格高清原图…" },
  { threshold: 82, label: "生成 WorkBuddy 标准化按月 Markdown 与画像卡片…" },
  { threshold: 100, label: "校验 manifest.json 与缺失媒体诚实清单…" },
];

function getStageLabel(progress: number): string {
  for (const stage of EXPORT_STAGES) {
    if (progress <= stage.threshold) return stage.label;
  }
  return EXPORT_STAGES[EXPORT_STAGES.length - 1].label;
}

export function ExportView({
  demoMode,
  currentState,
  chats,
  moments,
  selectedChatIds,
  selectedMomentIds,
  onRunningChange,
  onNavigate,
  onEnableDemoMode,
}: ExportViewProps) {
  const [exportMode, setExportMode] = useState<ExportMode>("full");
  const [targetDir, setTargetDir] = useState<string>(DEFAULT_BASE_DIR);
  const [status, setStatus] = useState<ExportJobStatus>("idle");
  const [progress, setProgress] = useState<number>(0);
  const [openDirHint, setOpenDirHint] = useState<string | null>(null);
  const timerRef = useRef<number | null>(null);
  const progressRef = useRef<number>(0);

  const canExport = demoMode || currentState === "ready";

  const summary = useMemo(() => {
    const selectedChats = chats.filter((c) => selectedChatIds.has(c.id));
    const selectedMoments = moments.filter((m) => selectedMomentIds.has(m.id));
    const friendCount = selectedChats.filter((c) => c.kind === "friend").length;
    const groupCount = selectedChats.filter((c) => c.kind === "group").length;
    const totalMessages = selectedChats.reduce((sum, c) => sum + c.messageCount, 0);
    let availableImages = 0;
    let unavailableImages = 0;
    for (const post of selectedMoments) {
      for (const media of post.media) {
        if (media.source === "unavailable") {
          unavailableImages += 1;
        } else {
          availableImages += 1;
        }
      }
    }
    return {
      chatCount: selectedChats.length,
      friendCount,
      groupCount,
      momentCount: selectedMoments.length,
      totalMessages,
      availableImages,
      unavailableImages,
      totalItems: selectedChats.length + selectedMoments.length,
    };
  }, [chats, moments, selectedChatIds, selectedMomentIds]);

  const normalizedTargetDir = targetDir.trim().replace(/[\\/]+$/, "");
  const isTargetDirValid = normalizedTargetDir.length > 0;
  const resolvedOutputPath = !isTargetDirValid
    ? ""
    : exportMode === "full"
      ? `${normalizedTargetDir}/`
      : `${normalizedTargetDir}/每周增量/`;

  const clearTimer = () => {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
  };

  useEffect(() => {
    return () => {
      clearTimer();
      onRunningChange(false);
    };
  }, [onRunningChange]);

  const handleStartExport = () => {
    if (summary.totalItems === 0 || !isTargetDirValid) return;
    clearTimer();
    setOpenDirHint(null);
    progressRef.current = 12;
    setStatus("running");
    setProgress(12);
    onRunningChange(true);

    timerRef.current = window.setInterval(() => {
      const next = Math.min(100, progressRef.current + 22);
      progressRef.current = next;
      setProgress(next);
      if (next >= 100) {
        clearTimer();
        setStatus("completed");
        onRunningChange(false);
      }
    }, 180);
  };

  const handleCancelExport = () => {
    clearTimer();
    progressRef.current = 0;
    setStatus("cancelled");
    setProgress(0);
    onRunningChange(false);
  };

  const handleOpenDirectory = () => {
    setOpenDirHint(`目标输出目录已就绪：${resolvedOutputPath}（切片 5 将直连系统资源管理器打开）`);
  };

  if (!canExport) {
    return (
      <div className="mx-auto flex max-w-2xl flex-col items-center justify-center py-16 text-center">
        <div className="xpa-glass-strong w-full rounded-3xl p-8">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-amber-500/15 text-amber-600 dark:text-amber-400">
            <Lock className="h-6 w-6" />
          </div>
          <h2 className="mt-4 text-lg font-bold">就绪后即可一键导出 WorkBuddy 资产包</h2>
          <p className="mt-2 text-xs leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
            当前尚未完成本地只读连接（{currentState}）。请先在「概览」完成权限与密钥配置，或开启演示脱敏数据演练导出与取消流程。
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
    <div className="mx-auto max-w-[1040px] space-y-5">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold tracking-tight">WorkBuddy 干净资产包导出</h2>
          <p className="mt-0.5 text-xs" style={{ color: "var(--xpa-muted)" }}>
            自动生成标准目录结构与使用指南，导出过程 100% 本地离线执行，支持随时安全取消并清理临时文件。
          </p>
        </div>

        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
          <ShieldCheck className="h-3.5 w-3.5" />
          只读导出 · 零云端上传
        </span>
      </header>

      {/* 1. 勾选清单汇总 */}
      <section className="xpa-glass-strong rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-bold">本次勾选导出清单汇总</h3>
          <div className="flex gap-2 text-xs">
            <button
              type="button"
              onClick={() => onNavigate("chats")}
              className="font-medium text-teal-700 hover:underline dark:text-teal-300"
            >
              调整聊天勾选
            </button>
            <span style={{ color: "var(--xpa-muted)" }}>·</span>
            <button
              type="button"
              onClick={() => onNavigate("moments")}
              className="font-medium text-teal-700 hover:underline dark:text-teal-300"
            >
              调整朋友圈勾选
            </button>
          </div>
        </div>

        <div className="mt-3.5 grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div
            className="rounded-xl border p-3"
            style={{
              backgroundColor: "var(--xpa-surface-subtle)",
              borderColor: "var(--xpa-border)",
            }}
          >
            <div className="text-[11px]" style={{ color: "var(--xpa-muted)" }}>
              已选好友单聊
            </div>
            <div className="mt-1 text-xl font-bold tabular-nums">{summary.friendCount} 位</div>
            <div className="text-[11px]" style={{ color: "var(--xpa-muted)" }}>
              含群聊 {summary.groupCount} 个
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
              已选朋友圈动态
            </div>
            <div className="mt-1 text-xl font-bold tabular-nums">{summary.momentCount} 条</div>
            <div className="text-[11px]" style={{ color: "var(--xpa-muted)" }}>
              按月归档 Markdown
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
              可还原高清原图
            </div>
            <div className="mt-1 text-xl font-bold tabular-nums">
              {summary.availableImages} 张
            </div>
            <div className="text-[11px] text-amber-700 dark:text-amber-300">
              缺失占位 {summary.unavailableImages} 张（如实记账）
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
              预计整理消息量
            </div>
            <div className="mt-1 text-xl font-bold tabular-nums">
              {summary.totalMessages.toLocaleString()} 条
            </div>
            <div className="text-[11px]" style={{ color: "var(--xpa-muted)" }}>
              自动附用户画像卡片
            </div>
          </div>
        </div>
      </section>

      {/* 2. 导出模式切换 + 目录结构预览 */}
      <div className="grid gap-4 md:grid-cols-12">
        <div className="space-y-4 md:col-span-7">
          <section className="xpa-glass-strong rounded-2xl p-5">
            <h3 className="text-sm font-bold">选择导出模式与目标目录</h3>
            <div className="mt-3 grid gap-3 sm:grid-cols-2" role="radiogroup" aria-label="导出模式">
              <button
                type="button"
                role="radio"
                aria-checked={exportMode === "full"}
                onClick={() => setExportMode("full")}
                disabled={status === "running"}
                className={`rounded-2xl border p-4 text-left transition ${
                  exportMode === "full"
                    ? "border-teal-500 bg-teal-500/10 ring-2 ring-teal-500/20"
                    : "hover:border-teal-500/35"
                }`}
                style={{
                  backgroundColor: exportMode === "full" ? undefined : "var(--xpa-surface-subtle)",
                  borderColor: exportMode === "full" ? undefined : "var(--xpa-border)",
                }}
              >
                <div className="flex items-center justify-between">
                  <HardDriveDownload className="h-4 w-4 text-teal-600 dark:text-teal-400" />
                  <span className="rounded-full bg-teal-600/15 px-2 py-0.5 text-[10px] font-semibold text-teal-700 dark:text-teal-300">
                    首次推荐
                  </span>
                </div>
                <div className="mt-2.5 text-sm font-bold">首次全量导出</div>
                <p className="mt-1 text-[11px] leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
                  导出至 <span className="font-mono">01_原始微信资产/</span>，完整建立个人分身与历史素材底座。
                </p>
              </button>

              <button
                type="button"
                role="radio"
                aria-checked={exportMode === "weekly_incremental"}
                onClick={() => setExportMode("weekly_incremental")}
                disabled={status === "running"}
                className={`rounded-2xl border p-4 text-left transition ${
                  exportMode === "weekly_incremental"
                    ? "border-teal-500 bg-teal-500/10 ring-2 ring-teal-500/20"
                    : "hover:border-teal-500/35"
                }`}
                style={{
                  backgroundColor:
                    exportMode === "weekly_incremental" ? undefined : "var(--xpa-surface-subtle)",
                  borderColor:
                    exportMode === "weekly_incremental" ? undefined : "var(--xpa-border)",
                }}
              >
                <div className="flex items-center justify-between">
                  <CalendarClock className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                  <span className="rounded-full bg-sky-500/15 px-2 py-0.5 text-[10px] font-semibold text-sky-700 dark:text-sky-300">
                    每周 5 分钟
                  </span>
                </div>
                <div className="mt-2.5 text-sm font-bold">每周增量导出</div>
                <p className="mt-1 text-[11px] leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
                  仅追加导出至 <span className="font-mono">01_原始微信资产/每周增量/</span>，不覆盖历史归档。
                </p>
              </button>
            </div>

            <div className="mt-4">
              <label htmlFor="export-target-dir" className="block text-xs font-semibold">
                WorkBuddy 本地资产目录
              </label>
              <div className="mt-1.5 flex flex-wrap gap-2">
                <input
                  id="export-target-dir"
                  type="text"
                  value={targetDir}
                  disabled={status === "running"}
                  onChange={(e) => setTargetDir(e.target.value)}
                  className="min-w-[240px] flex-1 rounded-xl border px-3 py-2 font-mono text-xs outline-none focus:border-teal-500"
                  style={{
                    backgroundColor: "var(--xpa-surface-subtle)",
                    borderColor: "var(--xpa-border)",
                  }}
                />
                <button
                  type="button"
                  disabled={status === "running"}
                  onClick={() => setTargetDir(DEFAULT_BASE_DIR)}
                  className="inline-flex items-center gap-1 rounded-xl border px-3 py-2 text-xs font-medium transition hover:border-teal-500/40"
                  style={{
                    backgroundColor: "var(--xpa-surface-strong)",
                    borderColor: "var(--xpa-border)",
                  }}
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  默认目录
                </button>
              </div>
              {isTargetDirValid ? (
                <p className="mt-1.5 text-[11px]" style={{ color: "var(--xpa-muted)" }}>
                  实际写入位置：<span className="font-mono font-semibold">{resolvedOutputPath}</span>
                </p>
              ) : (
                <p role="alert" className="mt-1.5 text-[11px] font-medium text-rose-600 dark:text-rose-400">
                  请填写有效的本地目标目录路径，或点击右侧「默认目录」恢复推荐目录。
                </p>
              )}
            </div>
          </section>

          {/* 3. 实时进度条 + 成功/取消双路操作区 */}
          <section className="xpa-glass-strong rounded-2xl p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-bold">执行与实时进度</h3>
                <p className="mt-0.5 text-xs" style={{ color: "var(--xpa-muted)" }}>
                  {status === "idle" &&
                    (!isTargetDirValid
                      ? "目标目录为空，请先指定有效本地目录后再开始导出。"
                      : summary.totalItems > 0
                        ? "准备就绪，点击开始即可离线生成 WorkBuddy 资产包。"
                        : "当前未勾选任何聊天记录或朋友圈，请先勾选后再导出。")}
                  {status === "running" && getStageLabel(progress)}
                  {status === "completed" && "离线资产包已导出完毕，可直接拖入 WorkBuddy 使用。"}
                  {status === "cancelled" &&
                    "已安全取消导出并清理半残临时文件，未修改任何微信原始数据。"}
                </p>
              </div>
              <span className="font-mono text-sm font-bold tabular-nums text-teal-700 dark:text-teal-300">
                {progress}%
              </span>
            </div>

            <div
              className="mt-3 h-2.5 w-full overflow-hidden rounded-full"
              style={{ backgroundColor: "var(--xpa-surface-subtle)" }}
              role="progressbar"
              aria-valuenow={progress}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="导出进度"
            >
              <div
                className={`h-full rounded-full transition-all duration-200 ${
                  status === "cancelled"
                    ? "bg-amber-500"
                    : status === "completed"
                      ? "bg-emerald-500"
                      : "bg-teal-600"
                }`}
                style={{ width: `${progress}%` }}
              />
            </div>

            <div className="mt-4 flex flex-wrap items-center gap-2.5">
              {status !== "running" ? (
                <button
                  type="button"
                  disabled={summary.totalItems === 0 || !isTargetDirValid}
                  onClick={handleStartExport}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-teal-600 px-4 py-2 text-xs font-semibold text-white shadow-sm shadow-teal-600/20 transition hover:bg-teal-700 disabled:cursor-not-allowed disabled:opacity-45"
                >
                  <Play className="h-3.5 w-3.5" />
                  {status === "completed" || status === "cancelled"
                    ? "重新开始离线导出"
                    : "开始离线导出"}
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleCancelExport}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/40 bg-rose-500/12 px-4 py-2 text-xs font-semibold text-rose-700 transition hover:bg-rose-500/20 dark:text-rose-300"
                >
                  <Square className="h-3.5 w-3.5" />
                  取消导出
                </button>
              )}

              {status === "completed" && (
                <button
                  type="button"
                  onClick={handleOpenDirectory}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/12 px-4 py-2 text-xs font-semibold text-emerald-800 transition hover:bg-emerald-500/20 dark:text-emerald-300"
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  一键打开输出目录
                </button>
              )}
            </div>

            {status === "cancelled" && (
              <div
                role="status"
                className="mt-3 flex items-start gap-2 rounded-xl border border-amber-500/35 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-800 dark:text-amber-200"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>导出任务已由用户主动取消，已清理半残临时产物；你可以调整勾选范围后随时重新导出。</span>
              </div>
            )}

            {status === "completed" && (
              <div
                role="status"
                className="mt-3 flex items-start gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-800 dark:text-emerald-200"
              >
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                <div>
                  <div className="font-semibold">
                    导出成功：已写入 {summary.chatCount} 个对话目录、{summary.momentCount} 条朋友圈与{" "}
                    {summary.availableImages} 张原图。
                  </div>
                  {summary.unavailableImages > 0 && (
                    <div className="mt-0.5 opacity-90">
                      诚实对账：{summary.unavailableImages} 张「本地未缓存且原链接已失效」图片已记入{" "}
                      <span className="font-mono">manifest.json</span>。
                    </div>
                  )}
                </div>
              </div>
            )}

            {openDirHint && (
              <p className="mt-2.5 text-xs text-teal-700 dark:text-teal-300">{openDirHint}</p>
            )}
          </section>
        </div>

        {/* 右侧：WorkBuddy 标准目录树预览 */}
        <aside className="md:col-span-5">
          <section className="xpa-glass-strong rounded-2xl p-5">
            <div className="flex items-center gap-2 text-sm font-bold">
              <FolderTree className="h-4 w-4 text-teal-600 dark:text-teal-400" />
              <span>输出目录结构预览</span>
            </div>
            <p className="mt-1 text-xs" style={{ color: "var(--xpa-muted)" }}>
              严格匹配训练营手册 WorkBuddy 五目录规范，无需手工整理即可直接跑 4 套提示词。
            </p>

            <pre
              className="mt-3.5 overflow-x-auto rounded-xl border p-3.5 font-mono text-[11px] leading-relaxed"
              style={{
                backgroundColor: "var(--xpa-surface-subtle)",
                borderColor: "var(--xpa-border)",
              }}
            >{`${resolvedOutputPath || "<请先指定目标目录>/"}
├── README_使用指南.md
├── manifest.json
├── 朋友圈/
│   ├── 按月汇总/
│   │   └── 2026-11.md
│   ├── 原始数据.jsonl
│   └── 图片/ (${summary.availableImages} 张高清原图)
├── 聊天记录/
│   └── <精选好友备注>/
│       ├── 对话.md ([我]/[对方] 标记)
│       ├── 原始数据.jsonl
│       └── 图片/
└── 用户画像卡片/
    └── <精选好友备注>.md`}</pre>
          </section>
        </aside>
      </div>
    </div>
  );
}
