import { useCallback, useEffect, useState } from "react";
import * as Separator from "@radix-ui/react-separator";
import * as Tabs from "@radix-ui/react-tabs";
import { MacAccessWizard } from "./components/MacAccessWizard";
import {
  type CommandError,
  type EngineCapabilities,
  type HealthCheckResponse,
  type RuntimeReadinessState,
  type SnsPreviewResponse,
  getEngineCapabilities,
  healthCheck,
  isCommandError,
  isTauriRuntime,
  loadSnsMomentsPreview,
  validateSessionRequest,
} from "./lib/ipc";

type NavSection = "overview" | "chats" | "moments" | "export";

const STATE_LABELS: Record<
  RuntimeReadinessState,
  { title: string; badgeClass: string; hint: string }
> = {
  env_unready: {
    title: "环境未就绪",
    badgeClass: "bg-amber-500/15 text-amber-900 dark:text-amber-300 border-amber-600/40",
    hint: "未检测到微信数据目录或尚未授予磁盘只读访问权限。",
  },
  version_gated: {
    title: "版本安全拦截",
    badgeClass: "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30",
    hint: "命中微信版本红/黄灯门禁，已暂停敏感读取动作。",
  },
  key_missing_or_invalid: {
    title: "缺少有效密钥",
    badgeClass: "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30",
    hint: "需完成一次取钥或导入本地 64 位只读密钥文件。",
  },
  ready: {
    title: "只读连接就绪",
    badgeClass: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
    hint: "可离线浏览聊天记录、朋友圈九宫格并导出 WorkBuddy 资产包。",
  },
};

const NAV_ITEMS: Array<{ value: NavSection; label: string; caption: string }> = [
  { value: "overview", label: "概览", caption: "环境体检与只读保障" },
  { value: "chats", label: "聊天记录", caption: "切片 4 接入会话检索" },
  { value: "moments", label: "朋友圈", caption: "双通道原图与残影去重" },
  { value: "export", label: "导出任务", caption: "切片 5 接入 WorkBuddy 包" },
];

export function App() {
  const [darkMode, setDarkMode] = useState(false);
  const [activeTab, setActiveTab] = useState<NavSection>("overview");
  const [health, setHealth] = useState<HealthCheckResponse | null>(null);
  const [capabilities, setCapabilities] = useState<EngineCapabilities | null>(null);
  const [ipcNotice, setIpcNotice] = useState<string>("正在连接桌面宿主内核…");
  const [lastRejection, setLastRejection] = useState<CommandError | null>(null);
  const [busy, setBusy] = useState(false);
  const [macKeyReady, setMacKeyReady] = useState(false);
  const [activeAccountDir, setActiveAccountDir] = useState<string | null>(null);
  const [snsPreview, setSnsPreview] = useState<SnsPreviewResponse | null>(null);
  const [snsLoading, setSnsLoading] = useState(false);
  const [snsError, setSnsError] = useState<CommandError | null>(null);
  const [allowCloudFallback, setAllowCloudFallback] = useState(false);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", darkMode);
  }, [darkMode]);

  const refreshHealth = useCallback(async () => {
    if (!isTauriRuntime()) {
      setIpcNotice("当前为纯浏览器预览模式（未挂载 Tauri 桌面宿主）。");
      return;
    }
    setBusy(true);
    try {
      const [h, caps] = await Promise.all([healthCheck(), getEngineCapabilities()]);
      setHealth(h);
      setCapabilities(caps);
      setIpcNotice(`已连通桌面内核 v${h.appVersion}（${h.platform}/${h.arch} · 只读模式）`);
    } catch (err) {
      setIpcNotice(`自检调用异常：${String(err)}`);
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void refreshHealth();
  }, [refreshHealth]);

  const handleTestGuardRejection = useCallback(async () => {
    if (!isTauriRuntime()) {
      setLastRejection({
        code: "ENV_UNREADY",
        state: "env_unready",
        message: "纯浏览器预览无法直连本机 Rust 内核，请在 Tauri 桌面窗口中执行。",
        recoverable: true,
        nextAction: "通过 Tauri 桌面端启动后再验证真实 IPC 拦截。",
      });
      return;
    }
    setBusy(true);
    try {
      await validateSessionRequest({
        platform: "windows",
        dataDirExists: false,
        fullDiskAccessGranted: true,
        wechatVersion: "3.9.12.15",
        yellowRiskAcknowledged: false,
        dbKeyHex: "invalid-key",
      });
    } catch (err) {
      if (isCommandError(err)) {
        setLastRejection(err);
      } else {
        setIpcNotice(`收到非预期错误：${String(err)}`);
      }
    } finally {
      setBusy(false);
    }
  }, []);

  const handleMacReadyChange = useCallback((ready: boolean, accountDirName: string | null) => {
    setMacKeyReady(ready);
    setActiveAccountDir(accountDirName);
  }, []);

  const handleLoadMomentsPreview = useCallback(async () => {
    setSnsError(null);
    if (!isTauriRuntime()) {
      setSnsError({
        code: "ENV_UNREADY",
        state: "env_unready",
        message: "纯浏览器预览模式无法只读连接本机微信数据库，请在桌面端窗口加载。",
        recoverable: true,
        nextAction: "通过桌面应用完成权限体检与密钥导入后加载朋友圈。",
      });
      return;
    }
    setSnsLoading(true);
    try {
      const res = await loadSnsMomentsPreview({
        accountDirName: activeAccountDir,
        limit: 12,
        offset: 0,
        allowCloudFallback,
      });
      setSnsPreview(res);
    } catch (err) {
      if (isCommandError(err)) {
        setSnsError(err);
      } else {
        setSnsError({
          code: "SNS_LOAD_FAILED",
          state: "env_unready",
          message: `朋友圈只读加载失败：${String(err)}`,
          recoverable: true,
          nextAction: "请检查磁盘权限与本地密钥状态后重试。",
        });
      }
    } finally {
      setSnsLoading(false);
    }
  }, [activeAccountDir, allowCloudFallback]);

  const currentState: RuntimeReadinessState = macKeyReady
    ? "ready"
    : (health?.state ?? "env_unready");
  const badge = STATE_LABELS[currentState];

  return (
    <Tabs.Root
      value={activeTab}
      onValueChange={(value) => setActiveTab(value as NavSection)}
      orientation="vertical"
      className="flex h-screen w-screen overflow-hidden"
    >
      {/* 左侧四栏导航 */}
      <aside
        className="flex w-60 shrink-0 flex-col justify-between border-r p-4 backdrop-blur-xl"
        style={{
          backgroundColor: "var(--xpa-surface)",
          borderColor: "var(--xpa-border)",
        }}
      >
        <div className="space-y-5">
          <div className="flex items-center gap-3 px-2 pt-1">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-teal-600 text-sm font-semibold text-white shadow-sm">
              线
            </div>
            <div>
              <h1 className="text-sm font-semibold tracking-tight">线索 AI 私域助手</h1>
              <p className="text-xs" style={{ color: "var(--xpa-muted)" }}>
                MIT 开源 · 纯本地只读
              </p>
            </div>
          </div>

          <Separator.Root
            className="h-px w-full"
            style={{ backgroundColor: "var(--xpa-border)" }}
          />

          <Tabs.List aria-label="主功能导航" className="flex flex-col gap-1.5">
            {NAV_ITEMS.map((item) => (
              <Tabs.Trigger
                key={item.value}
                value={item.value}
                className="flex flex-col items-start rounded-xl px-3 py-2.5 text-left transition-colors data-[state=active]:bg-teal-600/12 data-[state=active]:text-teal-700 dark:data-[state=active]:text-teal-300 hover:bg-slate-500/8"
              >
                <span className="text-sm font-medium">{item.label}</span>
                <span className="text-[11px]" style={{ color: "var(--xpa-muted)" }}>
                  {item.caption}
                </span>
              </Tabs.Trigger>
            ))}
          </Tabs.List>
        </div>

        <div className="space-y-3">
          <Separator.Root
            className="h-px w-full"
            style={{ backgroundColor: "var(--xpa-border)" }}
          />
          <button
            type="button"
            onClick={() => setDarkMode((prev) => !prev)}
            className="w-full rounded-xl border px-3 py-2 text-xs font-medium transition-colors hover:bg-slate-500/10"
            style={{ borderColor: "var(--xpa-border)" }}
          >
            {darkMode ? "切换为浅色磨砂主题" : "切换为深色磨砂主题"}
          </button>
        </div>
      </aside>

      {/* 右侧主内容区 */}
      <main className="flex-1 overflow-y-auto p-6">
        <Tabs.Content value="overview" className="mx-auto max-w-4xl space-y-5 outline-none">
          <header className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-xl font-semibold tracking-tight">本地运行环境概览</h2>
              <p className="mt-1 text-sm" style={{ color: "var(--xpa-muted)" }}>
                {ipcNotice}
              </p>
            </div>
            <span
              className={`inline-flex items-center rounded-full border px-3 py-1 text-xs font-medium ${badge.badgeClass}`}
            >
              {badge.title}（{currentState}）
            </span>
          </header>

          <section
            className="rounded-2xl border p-5 backdrop-blur-md"
            style={{
              backgroundColor: "var(--xpa-surface-strong)",
              borderColor: "var(--xpa-border)",
            }}
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold">健康自检与四态门禁契约</h3>
                <p className="mt-1 text-sm" style={{ color: "var(--xpa-muted)" }}>
                  {health?.summary ?? badge.hint}
                </p>
                {health?.nextAction && (
                  <p className="mt-1 text-xs text-teal-700 dark:text-teal-300">
                    建议动作：{health.nextAction}
                  </p>
                )}
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void refreshHealth()}
                  className="rounded-xl bg-teal-600 px-3.5 py-2 text-xs font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-50"
                >
                  重新自检
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleTestGuardRejection()}
                  className="rounded-xl border px-3.5 py-2 text-xs font-medium transition-colors hover:bg-slate-500/10 disabled:opacity-50"
                  style={{ borderColor: "var(--xpa-border)" }}
                >
                  验证异常拦截
                </button>
              </div>
            </div>

            <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {(
                [
                  "env_unready",
                  "version_gated",
                  "key_missing_or_invalid",
                  "ready",
                ] as RuntimeReadinessState[]
              ).map((stateKey) => {
                const info = STATE_LABELS[stateKey];
                const isActive = stateKey === currentState;
                return (
                  <div
                    key={stateKey}
                    className={`rounded-xl border p-3 transition-colors ${
                      isActive ? "ring-2 ring-teal-500/50" : "opacity-75"
                    }`}
                    style={{ borderColor: "var(--xpa-border)" }}
                  >
                    <div className="text-xs font-semibold">{info.title}</div>
                    <div className="mt-0.5 font-mono text-[11px]" style={{ color: "var(--xpa-muted)" }}>
                      {stateKey}
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          {(!isTauriRuntime() || health?.platform === "macos") && (
            <MacAccessWizard
              platform={health?.platform ?? "macos"}
              onReadyChange={handleMacReadyChange}
            />
          )}

          {capabilities && (
            <section
              className="rounded-2xl border p-5 backdrop-blur-md"
              style={{
                backgroundColor: "var(--xpa-surface-strong)",
                borderColor: "var(--xpa-border)",
              }}
            >
              <h3 className="text-sm font-semibold">底层引擎合规与安全声明</h3>
              <ul className="mt-3 grid gap-2 text-xs sm:grid-cols-2">
                <li>按页内存只读 SQLCipher：{capabilities.readOnlySqlcipher ? "已启用" : "未启用"}</li>
                <li>纯硬盘缓存图片密钥推导：{capabilities.pureDiskImageKeys ? "已启用" : "未启用"}</li>
                <li>零常驻微信进程注入：{capabilities.zeroProcessInjection ? "已物理剔除" : "未确认"}</li>
                <li>
                  macOS Keychain 加密存钥：{capabilities.macosKeychainSupported ? "本机可用" : "非当前平台"}
                </li>
                <li>
                  朋友圈双通道原图与残影去重：
                  {capabilities.snsDualChannelMediaSupported ? "已启用" : "未启用"}
                </li>
                <li>
                  Windows x64 一次取钥模块：{capabilities.windowsDbKeySupported ? "本机可用" : "非当前平台"}
                </li>
              </ul>
            </section>
          )}

          {lastRejection && (
            <section
              className="rounded-2xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs"
              role="alert"
            >
              <div className="font-semibold text-rose-700 dark:text-rose-300">
                结构化拦截回执：{lastRejection.code}（{lastRejection.state}）
              </div>
              <p className="mt-1">{lastRejection.message}</p>
              <p className="mt-1 opacity-80">引导动作：{lastRejection.nextAction}</p>
            </section>
          )}
        </Tabs.Content>

        <Tabs.Content value="chats" className="mx-auto max-w-4xl outline-none">
          <div
            className="rounded-2xl border p-6"
            style={{
              backgroundColor: "var(--xpa-surface-strong)",
              borderColor: "var(--xpa-border)",
            }}
          >
            <h2 className="text-lg font-semibold">聊天记录（切片 1 占位框架）</h2>
            <p className="mt-2 text-sm" style={{ color: "var(--xpa-muted)" }}>
              底层只读 SQLCipher 引擎与消息解析模块已迁入就绪，完整好友/群聊筛选与对话预览将在切片 4 落地。
            </p>
          </div>
        </Tabs.Content>

        <Tabs.Content value="moments" className="mx-auto max-w-4xl space-y-4 outline-none">
          <div
            className="rounded-2xl border p-6"
            style={{
              backgroundColor: "var(--xpa-surface-strong)",
              borderColor: "var(--xpa-border)",
            }}
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-lg font-semibold">朋友圈双通道原图只读预览（切片 3 已接通）</h2>
                <p className="mt-1 text-xs" style={{ color: "var(--xpa-muted)" }}>
                  优先按 md5(tl_id_media_id_mt) 顺序（2 → 6 → 1）读取本地 Sns/Img 缓存原图，自动过滤已删重发残影；缺失项诚实标注。
                </p>
              </div>
              <div className="flex items-center gap-3">
                <label className="inline-flex items-center gap-1.5 text-xs">
                  <input
                    type="checkbox"
                    checked={allowCloudFallback}
                    onChange={(e) => setAllowCloudFallback(e.target.checked)}
                  />
                  无本地缓存时允许云端兜底
                </label>
                <button
                  type="button"
                  disabled={snsLoading}
                  onClick={() => void handleLoadMomentsPreview()}
                  className="rounded-xl bg-teal-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-teal-700 disabled:opacity-50"
                >
                  {snsLoading ? "只读加载中…" : "加载朋友圈只读预览"}
                </button>
              </div>
            </div>

            {snsError && (
              <div
                className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300"
                role="alert"
              >
                <div className="font-semibold">
                  {snsError.code}（{snsError.state}）
                </div>
                <p className="mt-1">{snsError.message}</p>
                <p className="mt-1 opacity-85">下一步：{snsError.nextAction}</p>
              </div>
            )}

            {snsPreview && (
              <div className="mt-4 space-y-4">
                <div className="flex flex-wrap gap-3 text-xs" style={{ color: "var(--xpa-muted)" }}>
                  <span>本次加载：{snsPreview.totalReturned} 条</span>
                  <span>已过滤已删重发残影：{snsPreview.filteredGhostCount} 条</span>
                  <span>
                    动态图片密钥：{snsPreview.imageKeysDerived ? "纯硬盘推导成功" : "未检测到 kvcomm 样本"}
                  </span>
                </div>
                {snsPreview.posts.map((post) => (
                  <article
                    key={post.tid}
                    className="rounded-xl border p-4"
                    style={{ borderColor: "var(--xpa-border)" }}
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold">{post.nickname}</span>
                      <span className="font-mono opacity-65">tid: {post.tid}</span>
                    </div>
                    {post.contentDesc && (
                      <p className="mt-2 whitespace-pre-wrap text-sm">{post.contentDesc}</p>
                    )}
                    {post.media.length > 0 && (
                      <div className="mt-3 grid grid-cols-3 gap-2">
                        {post.media.map((m, idx) => (
                          <div
                            key={`${post.tid}-${m.mediaId ?? idx}`}
                            className="overflow-hidden rounded-lg border p-2 text-[11px]"
                            style={{ borderColor: "var(--xpa-border)" }}
                          >
                            {m.available && m.dataUrl ? (
                              <img
                                src={m.dataUrl}
                                alt={m.statusLabel}
                                className="h-28 w-full rounded object-cover"
                              />
                            ) : (
                              <div className="flex h-28 items-center justify-center rounded bg-slate-500/10 px-2 text-center opacity-80">
                                {m.statusLabel}
                              </div>
                            )}
                            <div className="mt-1 truncate opacity-75">{m.statusLabel}</div>
                          </div>
                        ))}
                      </div>
                    )}
                  </article>
                ))}
              </div>
            )}
          </div>
        </Tabs.Content>

        <Tabs.Content value="export" className="mx-auto max-w-4xl outline-none">
          <div
            className="rounded-2xl border p-6"
            style={{
              backgroundColor: "var(--xpa-surface-strong)",
              borderColor: "var(--xpa-border)",
            }}
          >
            <h2 className="text-lg font-semibold">WorkBuddy 资产包导出（切片 1 占位框架）</h2>
            <p className="mt-2 text-sm" style={{ color: "var(--xpa-muted)" }}>
              一键干净资产包（含每周增量与 10 分钟脱敏样例包）将在切片 5 落地。
            </p>
          </div>
        </Tabs.Content>
      </main>
    </Tabs.Root>
  );
}

export default App;
