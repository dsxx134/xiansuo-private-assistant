import { useState } from "react";
import * as Checkbox from "@radix-ui/react-checkbox";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  FolderCheck,
  FolderSearch,
  HardDrive,
  KeyRound,
  Laptop,
  Lock,
  Monitor,
  PackageCheck,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  XCircle,
} from "lucide-react";
import type {
  CommandError,
  EngineCapabilities,
  RuntimeEvaluation,
  RuntimeReadinessState,
} from "../lib/ipc";
import { DEMO_VALID_KEY_HEX, isValidDbKeyHex } from "../lib/demoScene";
import type {
  DemoAccountSummary,
  NavSection,
  PlatformTarget,
} from "../types/assistant";

interface OverviewViewProps {
  demoMode: boolean;
  onEnableDemoMode: () => void;
  platform: PlatformTarget;
  onChangePlatform: (next: PlatformTarget) => void;
  evaluation: RuntimeEvaluation;
  capabilities: EngineCapabilities | null;
  account: DemoAccountSummary;
  ipcNotice: string;
  busy: boolean;
  lastRejection: CommandError | null;
  versionSubMode: "red" | "yellow";
  onChangeVersionSubMode: (mode: "red" | "yellow") => void;
  yellowRiskAcknowledged: boolean;
  onAcknowledgeYellowRisk: (acknowledged: boolean) => void;
  onConfirmYellowRiskDemo: () => void;
  onApplyDemoState: (state: RuntimeReadinessState) => void;
  onValidateKeySubmit: (candidateKey: string) => Promise<void>;
  onRefreshHealth: () => Promise<void>;
  onTestGuardRejection: () => Promise<void>;
  onNavigate: (tab: NavSection) => void;
  selectedChatCount: number;
  selectedMomentCount: number;
}

const STATE_META: Record<
  RuntimeReadinessState,
  {
    label: string;
    shortLabel: string;
    pillClass: string;
    dotClass: string;
    description: string;
  }
> = {
  env_unready: {
    label: "环境未就绪 / 权限待授予",
    shortLabel: "环境未就绪",
    pillClass:
      "border-amber-500/35 bg-amber-500/12 text-amber-800 dark:text-amber-300",
    dotClass: "bg-amber-500",
    description: "未检测到微信数据目录或 macOS 尚未授予完全磁盘访问权限。",
  },
  version_gated: {
    label: "版本安全拦截 / 风险待确认",
    shortLabel: "版本门禁",
    pillClass:
      "border-rose-500/35 bg-rose-500/12 text-rose-800 dark:text-rose-300",
    dotClass: "bg-rose-500",
    description: "命中红灯拦截或黄灯未实测版本提醒，绝不静默冒险读取。",
  },
  key_missing_or_invalid: {
    label: "缺少有效只读密钥",
    shortLabel: "等待密钥",
    pillClass:
      "border-sky-500/35 bg-sky-500/12 text-sky-800 dark:text-sky-300",
    dotClass: "bg-sky-500",
    description: "需完成一次取钥或导入本地 64 位只读密钥（零上传）。",
  },
  ready: {
    label: "只读连接就绪",
    shortLabel: "连接就绪",
    pillClass:
      "border-emerald-500/35 bg-emerald-500/12 text-emerald-800 dark:text-emerald-300",
    dotClass: "bg-emerald-500",
    description: "已通过本机只读自检，可离线浏览与导出 WorkBuddy 资产包。",
  },
};

const ALL_STATES: RuntimeReadinessState[] = [
  "env_unready",
  "version_gated",
  "key_missing_or_invalid",
  "ready",
];

export function OverviewView({
  demoMode,
  onEnableDemoMode,
  platform,
  onChangePlatform,
  evaluation,
  capabilities,
  account,
  ipcNotice,
  busy,
  lastRejection,
  versionSubMode,
  onChangeVersionSubMode,
  yellowRiskAcknowledged,
  onAcknowledgeYellowRisk,
  onConfirmYellowRiskDemo,
  onApplyDemoState,
  onValidateKeySubmit,
  onRefreshHealth,
  onTestGuardRejection,
  onNavigate,
  selectedChatCount,
  selectedMomentCount,
}: OverviewViewProps) {
  const [keyDraft, setKeyDraft] = useState("");
  const [keyError, setKeyError] = useState<string | null>(null);
  const [sampleStatus, setSampleStatus] = useState<"idle" | "generating" | "done">("idle");
  const [macSettingsOpened, setMacSettingsOpened] = useState(false);

  const meta = STATE_META[evaluation.state];
  const passedCount = evaluation.checks.filter((c) => c.passed).length;
  // Fail-Closed：实机模式未显式返回黄灯时一律按红灯拦截渲染；演示模式遵循当前切换与评估级别
  const effectiveVersionLevel: "red" | "yellow" = demoMode
    ? evaluation.versionLevel === "yellow" || evaluation.versionLevel === "red"
      ? evaluation.versionLevel
      : versionSubMode
    : evaluation.versionLevel === "yellow"
      ? "yellow"
      : "red";

  const handleGenerateSamplePack = () => {
    setSampleStatus("generating");
    window.setTimeout(() => {
      setSampleStatus("done");
    }, 320);
  };

  const handleKeyVerify = async () => {
    const trimmed = keyDraft.trim();
    if (!trimmed) {
      setKeyError("请先粘贴 64 位十六进制只读密钥，或点击右侧「填入演示只读密钥」。");
      return;
    }
    if (!isValidDbKeyHex(trimmed)) {
      setKeyError("密钥格式不合法：须为 64 位十六进制字符（已拒绝加载且不会回显输入内容）。");
      await onValidateKeySubmit(trimmed);
      return;
    }
    setKeyError(null);
    await onValidateKeySubmit(trimmed);
  };

  return (
    <div className="mx-auto max-w-[1060px] space-y-3.5">
      {/* 1. 顶部标题与模式条 */}
      <header className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-lg font-bold tracking-tight">工作台概览</h2>
            <span
              className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${meta.pillClass}`}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`} />
              {meta.label}
            </span>
            {demoMode && (
              <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-full border border-teal-500/30 bg-teal-500/10 px-2 py-0.5 text-[11px] font-medium text-teal-700 dark:text-teal-300">
                <Sparkles className="h-3 w-3" />
                脱敏演示模式
              </span>
            )}
          </div>
          <p className="mt-0.5 truncate text-[11px]" style={{ color: "var(--xpa-muted)" }}>
            {ipcNotice}
          </p>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          {!demoMode && (
            <button
              type="button"
              onClick={onEnableDemoMode}
              className="inline-flex items-center gap-1.5 rounded-xl bg-teal-600 px-3 py-1.5 text-xs font-semibold text-white shadow-sm shadow-teal-600/20 transition hover:bg-teal-700"
            >
              <Sparkles className="h-3.5 w-3.5" />
              开启演示体验模式
            </button>
          )}
          <button
            type="button"
            disabled={busy}
            onClick={() => void onRefreshHealth()}
            className="inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-medium transition hover:border-teal-500/40 disabled:opacity-50"
            style={{
              backgroundColor: "var(--xpa-surface-strong)",
              borderColor: "var(--xpa-border)",
            }}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
            重新自检
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void onTestGuardRejection()}
            className="inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-medium transition hover:border-rose-500/40 disabled:opacity-50"
            style={{
              backgroundColor: "var(--xpa-surface-strong)",
              borderColor: "var(--xpa-border)",
            }}
          >
            <ShieldAlert className="h-3.5 w-3.5 text-rose-500" />
            校验拦截保护
          </button>
        </div>
      </header>

      {/* 2. 100% 本地离线只读 · 零云端上传 醒目安心横幅 */}
      <section className="xpa-glass-strong relative overflow-hidden rounded-2xl border-emerald-500/25 px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
              <Lock className="h-4 w-4" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-[13px] font-bold text-emerald-800 dark:text-emerald-300">
                  100% 本地离线只读 · 零云端上传
                </h3>
                <span className="rounded-md bg-emerald-500/12 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                  全程断网可用
                </span>
              </div>
              <p className="mt-0.5 text-[11px] leading-snug" style={{ color: "var(--xpa-text-secondary)" }}>
                按页内存只读解密微信本地库，绝不写回原文件、绝不落盘明文库、绝不注入常驻进程，筛选与导出全程在本机完成。
              </p>
            </div>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-1.5 text-[10px] font-semibold">
            <span className="inline-flex items-center gap-1 rounded-lg bg-emerald-500/10 px-2 py-1 text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="h-3 w-3" />
              零原库写入
            </span>
            <span className="inline-flex items-center gap-1 rounded-lg bg-emerald-500/10 px-2 py-1 text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="h-3 w-3" />
              零进程注入
            </span>
            <span className="inline-flex items-center gap-1 rounded-lg bg-emerald-500/10 px-2 py-1 text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="h-3 w-3" />
              开源 MIT 可查
            </span>
          </div>
        </div>
      </section>

      {/* 3. 双端视角 & 四态契约切换器（演示模式下零依赖直切，实时模式下展示当前契约状态） */}
      <section className="xpa-glass rounded-2xl px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold tracking-wide" style={{ color: "var(--xpa-muted)" }}>
            顶层四态安全门禁与双端引导预览
          </h3>

          <div
            className="inline-flex items-center rounded-xl border p-0.5 text-[11px]"
            style={{
              backgroundColor: "var(--xpa-surface-subtle)",
              borderColor: "var(--xpa-border)",
            }}
            role="group"
            aria-label="切换系统平台视图"
          >
            <button
              type="button"
              onClick={() => onChangePlatform("windows")}
              className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-1 font-medium transition ${
                platform === "windows"
                  ? "bg-white text-slate-900 shadow-sm dark:bg-slate-700 dark:text-white"
                  : "text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
              }`}
            >
              <Monitor className="h-3.5 w-3.5" />
              Windows 端
            </button>
            <button
              type="button"
              onClick={() => onChangePlatform("macos")}
              className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-1 font-medium transition ${
                platform === "macos"
                  ? "bg-white text-slate-900 shadow-sm dark:bg-slate-700 dark:text-white"
                  : "text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
              }`}
            >
              <Laptop className="h-3.5 w-3.5" />
              苹果 macOS 端
            </button>
          </div>
        </div>

        <div className="mt-2.5 grid grid-cols-2 gap-2 sm:grid-cols-4">
          {ALL_STATES.map((stateKey) => {
            const info = STATE_META[stateKey];
            const isActive = evaluation.state === stateKey;
            return (
              <button
                key={stateKey}
                type="button"
                onClick={() => onApplyDemoState(stateKey)}
                aria-pressed={isActive}
                className={`min-w-0 overflow-hidden rounded-xl border px-3 py-2 text-left transition-all ${
                  isActive
                    ? "border-teal-500/60 bg-teal-500/8 ring-2 ring-teal-500/25 dark:bg-teal-500/15"
                    : "hover:border-teal-500/30"
                }`}
                style={{
                  backgroundColor: isActive ? undefined : "var(--xpa-surface-subtle)",
                  borderColor: isActive ? undefined : "var(--xpa-border)",
                }}
              >
                <div className="flex items-center justify-between gap-1.5">
                  <span className="inline-flex min-w-0 items-center gap-1.5 truncate whitespace-nowrap text-xs font-semibold">
                    <span className={`h-2 w-2 shrink-0 rounded-full ${info.dotClass}`} />
                    <span className="truncate">{info.shortLabel}</span>
                  </span>
                  {isActive && (
                    <span className="shrink-0 whitespace-nowrap rounded bg-teal-600/15 px-1.5 py-0.5 text-[10px] font-semibold text-teal-700 dark:text-teal-300">
                      当前
                    </span>
                  )}
                </div>
                <div
                  className="mt-0.5 truncate font-mono text-[10px]"
                  style={{ color: "var(--xpa-muted)" }}
                >
                  {stateKey}
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* 4. 四态核心引导与连接体检主区 */}
      <div className="grid gap-4 md:grid-cols-12">
        {/* 左侧主卡（7列）：随 4 态与双端动态展示 */}
        <div className="space-y-3.5 md:col-span-7">
          {evaluation.state === "env_unready" && platform === "macos" && (
            <section
              aria-label="苹果电脑完全磁盘访问权限引导"
              className="xpa-glass-strong rounded-2xl p-5"
            >
              <div className="flex items-start justify-between gap-3">
                <div>
                  <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-amber-800 dark:text-amber-300">
                    <HardDrive className="h-3.5 w-3.5" />
                    macOS 零命令行 3 步权限向导
                  </span>
                  <h3 className="mt-2 text-base font-bold">
                    授予「完全磁盘访问权限」以只读读取本地微信资产
                  </h3>
                  <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
                    系统沙箱默认拦截访问微信本地容器目录；仅需勾选一次，全程不关闭系统完整性保护（SIP），也不修改任何微信文件。
                  </p>
                </div>
              </div>

              <ol className="mt-4 space-y-3">
                <li
                  className="flex gap-3 rounded-xl border p-3.5"
                  style={{
                    backgroundColor: "var(--xpa-surface-subtle)",
                    borderColor: "var(--xpa-border)",
                  }}
                >
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-amber-500 text-xs font-bold text-white">
                    1
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold">自动体检微信目录（5 秒防挂死探测）</span>
                      <span className="rounded-md bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                        待授权
                      </span>
                    </div>
                    <p className="mt-1 font-mono text-[11px] break-all" style={{ color: "var(--xpa-muted)" }}>
                      ~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files
                    </p>
                  </div>
                </li>

                <li
                  className="flex gap-3 rounded-xl border p-3.5"
                  style={{
                    backgroundColor: "var(--xpa-surface-subtle)",
                    borderColor: "var(--xpa-border)",
                  }}
                >
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-teal-600 text-xs font-bold text-white">
                    2
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-semibold">
                      打开「系统设置 → 隐私与安全性 → 完全磁盘访问权限」
                    </div>
                    <p className="mt-1 text-xs" style={{ color: "var(--xpa-muted)" }}>
                      在列表中找到并勾选「线索 AI 私域助手」，如未出现可点左下角「+」从「应用程序」中选择。
                    </p>
                  </div>
                </li>

                <li
                  className="flex gap-3 rounded-xl border p-3.5"
                  style={{
                    backgroundColor: "var(--xpa-surface-subtle)",
                    borderColor: "var(--xpa-border)",
                  }}
                >
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-emerald-600 text-xs font-bold text-white">
                    3
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-semibold">返回本窗口，后台自动复检亮绿灯</div>
                    <p className="mt-1 text-xs" style={{ color: "var(--xpa-muted)" }}>
                      授权生效后无需敲命令，自动进入密钥导入与朋友圈九宫格只读浏览。
                    </p>
                  </div>
                </li>
              </ol>

              <div className="mt-4 flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => setMacSettingsOpened(true)}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-teal-600 px-4 py-2 text-xs font-semibold text-white shadow-sm shadow-teal-600/20 transition hover:bg-teal-700"
                >
                  一键直达系统设置
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    if (demoMode) {
                      onApplyDemoState("ready");
                    } else {
                      void onRefreshHealth();
                    }
                  }}
                  className="inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-medium transition hover:border-emerald-500/50 disabled:opacity-50"
                  style={{
                    backgroundColor: "var(--xpa-surface-strong)",
                    borderColor: "var(--xpa-border)",
                  }}
                >
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                  {demoMode ? "我已勾选，立即复检权限（演示演练）" : "我已勾选，立即复检权限"}
                </button>
              </div>

              {macSettingsOpened && (
                <div className="mt-3 rounded-xl border border-teal-500/30 bg-teal-500/10 px-3.5 py-2.5 text-xs text-teal-800 dark:text-teal-200">
                  已指引系统设置路径：隐私与安全性 → 完全磁盘访问权限。授权完成后点击「我已勾选，立即复检权限」即可放行。
                </div>
              )}
            </section>
          )}

          {evaluation.state === "env_unready" && platform === "windows" && (
            <section
              aria-label="Windows 数据目录检测引导"
              className="xpa-glass-strong rounded-2xl p-5"
            >
              <div className="flex items-start gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-2xl bg-amber-500/15 text-amber-600 dark:text-amber-400">
                  <FolderSearch className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold">尚未检测到本机微信 4.x 本地数据目录</h3>
                  <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
                    请先确认已在当前 Windows 电脑登录微信 4.x 桌面端，或在微信设置中查看文件管理目录位置；新手也可以直接体验内置脱敏演示数据。
                  </p>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap gap-2.5">
                <button
                  type="button"
                  onClick={() => void onRefreshHealth()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-teal-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-teal-700"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  重新探测微信目录
                </button>
                <button
                  type="button"
                  onClick={() => onApplyDemoState("ready")}
                  className="inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-medium transition hover:border-teal-500/40"
                  style={{
                    backgroundColor: "var(--xpa-surface-strong)",
                    borderColor: "var(--xpa-border)",
                  }}
                >
                  <Sparkles className="h-3.5 w-3.5 text-teal-600 dark:text-teal-400" />
                  切至脱敏就绪态预览
                </button>
              </div>
            </section>
          )}

          {evaluation.state === "version_gated" && (
            <section
              aria-label="Windows 微信版本安全门禁"
              className="xpa-glass-strong rounded-2xl p-5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                    effectiveVersionLevel === "red"
                      ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                      : "bg-amber-500/15 text-amber-800 dark:text-amber-300"
                  }`}
                >
                  <AlertTriangle className="h-3.5 w-3.5" />
                  {effectiveVersionLevel === "red"
                    ? demoMode
                      ? "红灯安全拦截（演示版本 3.9.12.15）"
                      : "红灯安全拦截（不可绕过）"
                    : demoMode
                      ? "黄灯风险待确认（演示版本 4.2.0.1）"
                      : "黄灯风险待确认"}
                </span>

                {demoMode && (
                  <div
                    className="inline-flex rounded-lg border p-0.5 text-[11px]"
                    style={{ borderColor: "var(--xpa-border)" }}
                  >
                    <button
                      type="button"
                      onClick={() => onChangeVersionSubMode("yellow")}
                      className={`rounded-md px-2 py-0.5 font-medium ${
                        effectiveVersionLevel === "yellow"
                          ? "bg-amber-500/20 text-amber-800 dark:text-amber-200"
                          : "opacity-70"
                      }`}
                    >
                      黄灯待确认
                    </button>
                    <button
                      type="button"
                      onClick={() => onChangeVersionSubMode("red")}
                      className={`rounded-md px-2 py-0.5 font-medium ${
                        effectiveVersionLevel === "red"
                          ? "bg-rose-500/20 text-rose-800 dark:text-rose-200"
                          : "opacity-70"
                      }`}
                    >
                      红灯拦截
                    </button>
                  </div>
                )}
              </div>

              <h3 className="mt-3 text-base font-bold">
                {effectiveVersionLevel === "red"
                  ? demoMode
                    ? "检测到旧版微信 3.x，已主动拦截以防账号风控"
                    : "命中微信版本红灯安全拦截，已停止敏感读取"
                  : "检测到未实测的微信 4.x 新版本，需显式勾选风险确认"}
              </h3>
              <p className="mt-1.5 text-xs leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
                {evaluation.summary}
              </p>

              {effectiveVersionLevel === "yellow" && demoMode ? (
                <div className="mt-4 space-y-3">
                  <label
                    className="flex cursor-pointer items-start gap-2.5 rounded-xl border p-3.5 text-xs"
                    style={{
                      backgroundColor: "var(--xpa-surface-subtle)",
                      borderColor: "var(--xpa-border)",
                    }}
                  >
                    <Checkbox.Root
                      id="yellow-risk-ack"
                      checked={yellowRiskAcknowledged}
                      onCheckedChange={(checked) => onAcknowledgeYellowRisk(checked === true)}
                      className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded border border-amber-500/70 bg-white text-white data-[state=checked]:border-teal-600 data-[state=checked]:bg-teal-600 dark:bg-slate-900"
                    >
                      <Checkbox.Indicator>
                        <Check className="h-3 w-3" />
                      </Checkbox.Indicator>
                    </Checkbox.Root>
                    <span className="leading-relaxed">
                      我已阅读风险说明，确认当前微信 4.2.0.1 尚未列入实测白名单，仍愿仅以 100% 本地只读模式继续。
                    </span>
                  </label>

                  <button
                    type="button"
                    disabled={!yellowRiskAcknowledged}
                    onClick={onConfirmYellowRiskDemo}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-teal-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-teal-700 disabled:cursor-not-allowed disabled:opacity-45"
                  >
                    确认风险并放行只读连接
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              ) : effectiveVersionLevel === "yellow" ? (
                <div className="mt-4 space-y-3">
                  <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-800 dark:text-amber-200">
                    检测到未实测的微信 4.x 版本，当前已暂停自动读取；确认版本状态后可点击「重新自检」，或使用已保存的本地只读密钥离线打开。
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void onRefreshHealth()}
                    className="inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-medium transition hover:border-teal-500/40 disabled:opacity-50"
                    style={{
                      backgroundColor: "var(--xpa-surface-strong)",
                      borderColor: "var(--xpa-border)",
                    }}
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
                    重新检测版本状态
                  </button>
                </div>
              ) : (
                <div className="mt-4 space-y-3">
                  <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3.5 text-xs text-rose-800 dark:text-rose-200">
                    红灯拦截不可强行绕过。请先确认安装并登录官方微信 4.0.x 绿灯区间版本后重新自检，或改用已保存的本地只读密钥离线打开历史库。
                  </div>
                  {!demoMode && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void onRefreshHealth()}
                      className="inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-medium transition hover:border-teal-500/40 disabled:opacity-50"
                      style={{
                        backgroundColor: "var(--xpa-surface-strong)",
                        borderColor: "var(--xpa-border)",
                      }}
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
                      升级后重新检测
                    </button>
                  )}
                </div>
              )}
            </section>
          )}

          {evaluation.state === "key_missing_or_invalid" && (
            <section
              aria-label="只读数据库密钥引导"
              className="xpa-glass-strong rounded-2xl p-5"
            >
              <div className="flex items-start gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-2xl bg-sky-500/15 text-sky-600 dark:text-sky-400">
                  <KeyRound className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold">配置 64 位本地只读密钥（一次连接、永久离线）</h3>
                  <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
                    密钥仅加密保存在本机系统凭据库（Windows Credential Manager / macOS Keychain），校验报错时绝不回显或写日志。
                  </p>
                </div>
              </div>

              <div className="mt-4 space-y-2.5">
                <label htmlFor="db-key-input" className="block text-xs font-medium">
                  输入 64 位十六进制只读密钥（演示校验）
                </label>
                <div className="flex flex-wrap gap-2">
                  <input
                    id="db-key-input"
                    type="password"
                    value={keyDraft}
                    onChange={(e) => {
                      setKeyDraft(e.target.value);
                      setKeyError(null);
                    }}
                    placeholder="粘贴 64 位十六进制密钥（0-9, a-f）"
                    className="min-w-[240px] flex-1 rounded-xl border px-3 py-2 font-mono text-xs outline-none focus:border-teal-500"
                    style={{
                      backgroundColor: "var(--xpa-surface-subtle)",
                      borderColor: "var(--xpa-border)",
                    }}
                  />
                  <button
                    type="button"
                    onClick={() => void handleKeyVerify()}
                    className="rounded-xl bg-teal-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-teal-700"
                  >
                    校验并连接
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setKeyDraft(DEMO_VALID_KEY_HEX);
                      setKeyError(null);
                    }}
                    className="rounded-xl border px-3 py-2 text-xs font-medium transition hover:border-teal-500/40"
                    style={{
                      backgroundColor: "var(--xpa-surface-strong)",
                      borderColor: "var(--xpa-border)",
                    }}
                  >
                    填入演示只读密钥
                  </button>
                </div>
                {keyError && (
                  <p role="alert" className="text-xs font-medium text-rose-600 dark:text-rose-400">
                    {keyError}
                  </p>
                )}
              </div>
            </section>
          )}

          {evaluation.state === "ready" && (
            <section
              aria-label="已连账号与私域资产概览"
              className="xpa-glass-strong rounded-2xl p-5"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <div className="flex h-11 w-11 items-center justify-center rounded-2xl bg-gradient-to-br from-teal-500 to-emerald-600 text-sm font-bold text-white shadow-md shadow-teal-600/20">
                    致远
                  </div>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-base font-bold">{account.displayName}</h3>
                      {platform === "macos" ? (
                        <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
                          macOS 完全磁盘权限已通过
                        </span>
                      ) : evaluation.versionLevel === "yellow" ? (
                        <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold text-amber-800 dark:text-amber-300">
                          微信 4.2.0.1 · 黄灯已确认
                        </span>
                      ) : (
                        <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
                          微信 {account.wechatVersion} · 绿灯安全
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-xs" style={{ color: "var(--xpa-muted)" }}>
                      {account.dataDirHint} · {account.lastSyncedLabel}
                    </p>
                  </div>
                </div>
              </div>

              <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div
                  className="rounded-xl border p-3"
                  style={{
                    backgroundColor: "var(--xpa-surface-subtle)",
                    borderColor: "var(--xpa-border)",
                  }}
                >
                  <div className="text-[11px]" style={{ color: "var(--xpa-muted)" }}>
                    单聊好友
                  </div>
                  <div className="mt-1 text-xl font-bold tabular-nums">{account.totalContacts}</div>
                  <div className="mt-0.5 text-[11px] text-teal-700 dark:text-teal-300">
                    已选导出 {selectedChatCount} 个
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
                    我的朋友圈
                  </div>
                  <div className="mt-1 text-xl font-bold tabular-nums">
                    {account.myMomentsCount}
                  </div>
                  <div className="mt-0.5 text-[11px] text-teal-700 dark:text-teal-300">
                    已选导出 {selectedMomentCount} 条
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
                    可读对话消息
                  </div>
                  <div className="mt-1 text-xl font-bold tabular-nums">
                    {account.totalMessages.toLocaleString()}
                  </div>
                  <div className="mt-0.5 text-[11px]" style={{ color: "var(--xpa-muted)" }}>
                    含 {account.totalGroups} 个群聊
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
                    全部动态库
                  </div>
                  <div className="mt-1 text-xl font-bold tabular-nums">{account.totalMoments}</div>
                  <div className="mt-0.5 text-[11px]" style={{ color: "var(--xpa-muted)" }}>
                    支持九宫格原图
                  </div>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => onNavigate("moments")}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-teal-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm shadow-teal-600/20 transition hover:bg-teal-700"
                >
                  浏览朋友圈九宫格
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate("chats")}
                  className="inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-medium transition hover:border-teal-500/40"
                  style={{
                    backgroundColor: "var(--xpa-surface-strong)",
                    borderColor: "var(--xpa-border)",
                  }}
                >
                  筛选单聊对象
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate("export")}
                  className="inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-medium transition hover:border-teal-500/40"
                  style={{
                    backgroundColor: "var(--xpa-surface-strong)",
                    borderColor: "var(--xpa-border)",
                  }}
                >
                  一键导出 WorkBuddy 包
                </button>
              </div>
            </section>
          )}

          {/* 10 分钟脱敏样例体验包卡片：全部 4 态下均对新手直接可见（含未连接微信场景） */}
          <section
            aria-label="10 分钟脱敏样例体验包"
            className="xpa-glass rounded-2xl p-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-teal-500/12 text-teal-600 dark:text-teal-400">
                  <PackageCheck className="h-5 w-5" />
                </div>
                <div>
                  <h4 className="text-sm font-semibold">新手尝鲜：一键生成「10 分钟脱敏样例体验包」</h4>
                  <p className="mt-0.5 text-xs" style={{ color: "var(--xpa-muted)" }}>
                    暂不连接真实微信也能立刻演练标准 WorkBuddy 五目录样例，直接照着训练营手册体验 AI 分身与素材库流程。
                  </p>
                </div>
              </div>
              <button
                type="button"
                disabled={sampleStatus === "generating"}
                onClick={handleGenerateSamplePack}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-teal-500/40 bg-teal-500/10 px-3.5 py-2 text-xs font-semibold text-teal-700 transition hover:bg-teal-500/20 dark:text-teal-300"
              >
                <FolderCheck className="h-3.5 w-3.5" />
                {sampleStatus === "generating"
                  ? "正在生成样例目录…"
                  : sampleStatus === "done"
                    ? "重新生成样例包"
                    : "生成 10 分钟样例包"}
              </button>
            </div>

            {sampleStatus === "done" && (
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2 text-xs text-emerald-800 dark:text-emerald-200">
                <span className="leading-relaxed">
                  已准备好脱敏样例目录预览：
                  <code className="mx-1 rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[11px]">
                    ~/我的AI私域系统/01_原始微信资产/样例体验包/
                  </code>
                  （当前为前端界面演练预览，真实本地写盘将在切片 5 导出引擎接入）。
                </span>
                <button
                  type="button"
                  onClick={() => {
                    if (!demoMode) {
                      onEnableDemoMode();
                    }
                    onNavigate("export");
                  }}
                  className="shrink-0 font-semibold underline underline-offset-2"
                >
                  {demoMode ? "查看五目录结构" : "进入演示查看五目录"}
                </button>
              </div>
            )}
          </section>
        </div>

        {/* 右侧体检明细栏（5列）：红黄绿体检项 + 合规能力宣言 */}
        <div className="space-y-3.5 md:col-span-5">
          <section className="xpa-glass-strong rounded-2xl p-4">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-bold">连接状态红黄绿体检卡</h3>
              <span className="rounded-full bg-slate-900/5 px-2 py-0.5 text-[11px] font-semibold tabular-nums dark:bg-white/10">
                {passedCount} / {evaluation.checks.length} 项通过
              </span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
              {evaluation.nextAction}
            </p>

            <ul className="mt-4 space-y-2.5">
              {evaluation.checks.map((item) => (
                <li
                  key={item.id}
                  className="flex items-start gap-2.5 rounded-xl border p-3 text-xs"
                  style={{
                    backgroundColor: "var(--xpa-surface-subtle)",
                    borderColor: "var(--xpa-border)",
                  }}
                >
                  {item.passed ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                  )}
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold">{item.label}</span>
                      <span
                        className={`text-[10px] font-semibold ${
                          item.passed
                            ? "text-emerald-700 dark:text-emerald-400"
                            : "text-amber-700 dark:text-amber-300"
                        }`}
                      >
                        {item.passed ? "绿灯通过" : "待处理"}
                      </span>
                    </div>
                    <p className="mt-0.5 leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
                      {item.detail}
                    </p>
                  </div>
                </li>
              ))}
            </ul>
          </section>

          <section className="xpa-glass rounded-2xl p-4">
            <div className="flex items-center gap-2 text-xs font-bold">
              <ShieldCheck className="h-4 w-4 text-teal-600 dark:text-teal-400" />
              <span>底层只读引擎安全声明</span>
            </div>
            <dl className="mt-3 grid grid-cols-2 gap-2 text-[11px]">
              <div
                className="rounded-xl border px-3 py-2"
                style={{
                  backgroundColor: "var(--xpa-surface-subtle)",
                  borderColor: "var(--xpa-border)",
                }}
              >
                <dt style={{ color: "var(--xpa-muted)" }}>按页内存只读</dt>
                <dd className="mt-0.5 font-semibold text-emerald-700 dark:text-emerald-400">
                  {capabilities?.readOnlySqlcipher === false ? "未启用" : "已启用"}
                </dd>
              </div>
              <div
                className="rounded-xl border px-3 py-2"
                style={{
                  backgroundColor: "var(--xpa-surface-subtle)",
                  borderColor: "var(--xpa-border)",
                }}
              >
                <dt style={{ color: "var(--xpa-muted)" }}>纯硬盘图片解密</dt>
                <dd className="mt-0.5 font-semibold text-emerald-700 dark:text-emerald-400">
                  {capabilities?.pureDiskImageKeys === false ? "未启用" : "已启用"}
                </dd>
              </div>
              <div
                className="rounded-xl border px-3 py-2"
                style={{
                  backgroundColor: "var(--xpa-surface-subtle)",
                  borderColor: "var(--xpa-border)",
                }}
              >
                <dt style={{ color: "var(--xpa-muted)" }}>常驻进程注入</dt>
                <dd className="mt-0.5 font-semibold text-emerald-700 dark:text-emerald-400">
                  {capabilities?.zeroProcessInjection === false ? "待核查" : "已物理剔除"}
                </dd>
              </div>
              <div
                className="rounded-xl border px-3 py-2"
                style={{
                  backgroundColor: "var(--xpa-surface-subtle)",
                  borderColor: "var(--xpa-border)",
                }}
              >
                <dt style={{ color: "var(--xpa-muted)" }}>MIT 开源透明</dt>
                <dd className="mt-0.5 font-semibold text-teal-700 dark:text-teal-300">
                  免商业加密壳
                </dd>
              </div>
            </dl>
          </section>

          {lastRejection && (
            <section
              role="alert"
              className="rounded-2xl border border-rose-500/35 bg-rose-500/10 p-4 text-xs"
            >
              <div className="font-semibold text-rose-700 dark:text-rose-300">
                门禁拦截自检回执：{lastRejection.code}（{lastRejection.state}）
              </div>
              <p className="mt-1 leading-relaxed">{lastRejection.message}</p>
              <p className="mt-1 opacity-80">下一步：{lastRejection.nextAction}</p>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
