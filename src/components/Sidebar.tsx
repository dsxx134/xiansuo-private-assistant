import * as Separator from "@radix-ui/react-separator";
import * as Switch from "@radix-ui/react-switch";
import * as Tabs from "@radix-ui/react-tabs";
import {
  Download,
  Images,
  LayoutDashboard,
  MessageSquareText,
  Moon,
  ShieldCheck,
  Sparkles,
  Sun,
} from "lucide-react";
import type { RuntimeReadinessState } from "../lib/ipc";
import type { NavSection } from "../types/assistant";

interface SidebarProps {
  activeTab: NavSection;
  darkMode: boolean;
  onToggleDarkMode: (next: boolean) => void;
  demoMode: boolean;
  onToggleDemoMode: (next: boolean) => void;
  currentState: RuntimeReadinessState;
  selectedChatCount: number;
  selectedMomentCount: number;
  exportRunning: boolean;
}

const STATE_DOT_CLASS: Record<RuntimeReadinessState, { dot: string; label: string }> = {
  env_unready: { dot: "bg-amber-500", label: "待授权 / 未就绪" },
  version_gated: { dot: "bg-rose-500", label: "版本安全门禁" },
  key_missing_or_invalid: { dot: "bg-sky-500", label: "等待只读密钥" },
  ready: { dot: "bg-emerald-500", label: "只读连接就绪" },
};

const NAV_ITEMS: Array<{
  value: NavSection;
  label: string;
  caption: string;
  icon: typeof LayoutDashboard;
}> = [
  {
    value: "overview",
    label: "概览",
    caption: "环境体检与安心说明",
    icon: LayoutDashboard,
  },
  {
    value: "chats",
    label: "聊天记录",
    caption: "好友与群聊多选预览",
    icon: MessageSquareText,
  },
  {
    value: "moments",
    label: "朋友圈",
    caption: "九宫格原图与筛选",
    icon: Images,
  },
  {
    value: "export",
    label: "导出任务",
    caption: "WorkBuddy 干净资产包",
    icon: Download,
  },
];

export function Sidebar({
  activeTab,
  darkMode,
  onToggleDarkMode,
  demoMode,
  onToggleDemoMode,
  currentState,
  selectedChatCount,
  selectedMomentCount,
  exportRunning,
}: SidebarProps) {
  const statusInfo = STATE_DOT_CLASS[currentState];

  return (
    <aside className="xpa-sidebar-glass flex w-[224px] shrink-0 flex-col justify-between p-3.5">
      <div>
        <div className="flex items-center gap-2.5 px-1 py-0.5">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-teal-600 to-emerald-600 text-white shadow-md shadow-teal-600/20">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <h1 className="truncate text-[14px] font-bold tracking-tight">线索 AI 私域助手</h1>
            <p className="mt-0.5 text-[10px] font-medium" style={{ color: "var(--xpa-muted)" }}>
              本地离线只读 · MIT 开源
            </p>
          </div>
        </div>

        <div
          className="mt-2.5 flex items-center justify-between rounded-xl border px-2.5 py-1.5 text-[11px]"
          style={{
            backgroundColor: "var(--xpa-surface-subtle)",
            borderColor: "var(--xpa-border)",
          }}
        >
          <span className="inline-flex items-center gap-1.5 font-medium">
            <span className={`h-2 w-2 rounded-full ${statusInfo.dot}`} />
            {statusInfo.label}
          </span>
          <span className="font-mono text-[10px]" style={{ color: "var(--xpa-muted)" }}>
            v0.1
          </span>
        </div>

        <Separator.Root
          className="my-3 h-px w-full"
          style={{ backgroundColor: "var(--xpa-border)" }}
        />

        <Tabs.List aria-label="主导航栏" className="flex flex-col gap-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.value;
            let badgeText: string | null = null;
            if (item.value === "chats" && selectedChatCount > 0) {
              badgeText = `${selectedChatCount}`;
            } else if (item.value === "moments" && selectedMomentCount > 0) {
              badgeText = `${selectedMomentCount}`;
            } else if (item.value === "export" && exportRunning) {
              badgeText = "导出中";
            }

            return (
              <Tabs.Trigger
                key={item.value}
                value={item.value}
                className={`group flex w-full items-center gap-2.5 rounded-xl px-2.5 py-2 text-left transition-all outline-none ${
                  isActive
                    ? "bg-teal-600 text-white shadow-md shadow-teal-600/20 dark:bg-teal-500/25 dark:text-teal-200 dark:ring-1 dark:ring-teal-400/35"
                    : "hover:bg-slate-900/5 dark:hover:bg-white/5"
                }`}
              >
                <span
                  className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg transition-colors ${
                    isActive
                      ? "bg-white/20 text-white dark:bg-teal-400/20 dark:text-teal-200"
                      : "bg-slate-900/5 text-slate-600 dark:bg-white/8 dark:text-slate-300"
                  }`}
                >
                  <Icon className="h-4 w-4" />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[13px] font-semibold">{item.label}</span>
                    {badgeText && (
                      <span
                        className={`shrink-0 rounded-full px-1.5 py-0.5 text-[10px] font-semibold tabular-nums ${
                          isActive
                            ? "bg-white/25 text-white dark:bg-teal-400/30 dark:text-teal-100"
                            : "bg-teal-600/12 text-teal-700 dark:bg-teal-400/15 dark:text-teal-300"
                        }`}
                      >
                        {badgeText}
                      </span>
                    )}
                  </div>
                  <div
                    className={`truncate text-[10px] ${
                      isActive
                        ? "text-teal-50/90 dark:text-teal-200/80"
                        : "text-slate-500 dark:text-slate-400"
                    }`}
                  >
                    {item.caption}
                  </div>
                </div>
              </Tabs.Trigger>
            );
          })}
        </Tabs.List>
      </div>

      <div className="space-y-2 pt-3">
        <div
          className="rounded-xl border p-2.5"
          style={{
            backgroundColor: "var(--xpa-surface-subtle)",
            borderColor: "var(--xpa-border)",
          }}
        >
          <div className="flex items-center justify-between gap-2">
            <label
              htmlFor="demo-mode-switch"
              className="flex cursor-pointer items-center gap-1.5 text-xs font-medium"
            >
              <Sparkles className="h-3.5 w-3.5 text-teal-600 dark:text-teal-400" />
              <span>演示脱敏数据</span>
            </label>
            <Switch.Root
              id="demo-mode-switch"
              aria-label="切换演示脱敏数据模式"
              checked={demoMode}
              onCheckedChange={onToggleDemoMode}
              className="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full bg-slate-300 transition-colors data-[state=checked]:bg-teal-600 dark:bg-slate-600 dark:data-[state=checked]:bg-teal-500"
            >
              <Switch.Thumb className="block h-4 w-4 translate-x-0.5 rounded-full bg-white shadow transition-transform data-[state=checked]:translate-x-[18px]" />
            </Switch.Root>
          </div>
          <p className="mt-1 text-[10px] leading-snug" style={{ color: "var(--xpa-muted)" }}>
            {demoMode
              ? "100% 脱敏虚拟样例，零依赖体验。"
              : "连接本机只读内核，零云端上传。"}
          </p>
        </div>

        <button
          type="button"
          onClick={() => onToggleDarkMode(!darkMode)}
          className="flex w-full items-center justify-between rounded-xl border px-3 py-2 text-xs font-medium transition hover:border-teal-500/40"
          style={{
            backgroundColor: "var(--xpa-surface-strong)",
            borderColor: "var(--xpa-border)",
          }}
        >
          <span className="inline-flex items-center gap-2">
            {darkMode ? (
              <Sun className="h-3.5 w-3.5 text-amber-400" />
            ) : (
              <Moon className="h-3.5 w-3.5 text-slate-600" />
            )}
            <span>{darkMode ? "切换浅色磨砂" : "切换深色磨砂"}</span>
          </span>
          <span className="text-[10px]" style={{ color: "var(--xpa-muted)" }}>
            {darkMode ? "深色" : "浅色"}
          </span>
        </button>
      </div>
    </aside>
  );
}
