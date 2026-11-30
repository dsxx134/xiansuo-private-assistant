import { useCallback, useEffect, useRef, useState } from "react";
import * as Separator from "@radix-ui/react-separator";
import * as Tabs from "@radix-ui/react-tabs";
import {
  type ChatMessageItem,
  type ChatSessionSummary,
  type CommandError,
  type ContactSummary,
  type DecryptImageResult,
  type DeriveImageKeysResult,
  type EngineCapabilities,
  type HealthCheckResponse,
  type MomentsPage,
  type OfflineSessionSummary,
  type RuntimeReadinessState,
  type VersionGateLevel,
  type WindowsEnvironmentReport,
  cancelWindowsKeyCapture,
  captureWindowsDbKey,
  decryptImageFile,
  deleteAccountDbKey,
  deriveImageKeys,
  getEngineCapabilities,
  healthCheck,
  isCommandError,
  isTauriRuntime,
  listContacts,
  listMessages,
  listMoments,
  listSessions,
  openOfflineSession,
  probeWindowsEnvironment,
  saveAccountDbKey,
  validateSessionRequest,
} from "./lib/ipc";

type NavSection = "overview" | "chats" | "moments" | "export";

const STATE_LABELS: Record<
  RuntimeReadinessState,
  { title: string; badgeClass: string; hint: string }
> = {
  env_unready: {
    title: "环境未就绪",
    badgeClass: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
    hint: "未检测到微信程序或本地数据目录，或尚未授予磁盘只读访问权限。",
  },
  version_gated: {
    title: "版本安全拦截",
    badgeClass: "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30",
    hint: "命中微信版本红/黄灯门禁，已暂停敏感读取动作。",
  },
  key_missing_or_invalid: {
    title: "缺少有效密钥",
    badgeClass: "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30",
    hint: "需完成一次取钥或导入本地 64 位只读密钥并验通本地库。",
  },
  ready: {
    title: "只读连接就绪",
    badgeClass: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
    hint: "可离线浏览聊天记录、朋友圈与纯硬盘还原图片，关掉微信仍可工作。",
  },
};

const TRAFFIC_LIGHT: Record<
  VersionGateLevel,
  { label: string; dotClass: string; badgeClass: string }
> = {
  green: {
    label: "绿灯放行",
    dotClass: "bg-emerald-500",
    badgeClass: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
  },
  yellow: {
    label: "黄灯待确认",
    dotClass: "bg-amber-500",
    badgeClass: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
  },
  red: {
    label: "红灯拦截",
    dotClass: "bg-rose-500",
    badgeClass: "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30",
  },
};

const NAV_ITEMS: Array<{ value: NavSection; label: string; caption: string }> = [
  { value: "overview", label: "概览", caption: "红黄绿体检与一次取钥" },
  { value: "chats", label: "聊天记录", caption: "离线只读会话与消息" },
  { value: "moments", label: "朋友圈", caption: "离线只读时间线预览" },
  { value: "export", label: "导出任务", caption: "切片 5 接入 WorkBuddy 包" },
];

function formatUnixTime(ts: number): string {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleString("zh-CN", { hour12: false });
}

export function App() {
  const [darkMode, setDarkMode] = useState(false);
  const [activeTab, setActiveTab] = useState<NavSection>("overview");
  const [health, setHealth] = useState<HealthCheckResponse | null>(null);
  const [capabilities, setCapabilities] = useState<EngineCapabilities | null>(null);
  const [winProbe, setWinProbe] = useState<WindowsEnvironmentReport | null>(null);
  const [ipcNotice, setIpcNotice] = useState<string>("正在连接桌面宿主内核…");
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [lastRejection, setLastRejection] = useState<CommandError | null>(null);
  const [busy, setBusy] = useState(false);
  const [capturing, setCapturing] = useState(false);

  // Windows 连接配置与黄灯确认
  const [installDir, setInstallDir] = useState("");
  const [dataDir, setDataDir] = useState("");
  const [kvcommDir, setKvcommDir] = useState("");
  const [selectedAccountId, setSelectedAccountId] = useState("");
  const [yellowAck, setYellowAck] = useState(false);
  const [manualKeyHex, setManualKeyHex] = useState("");

  // 离线只读与纯硬盘图片验证状态
  const [offlineSummary, setOfflineSummary] = useState<OfflineSessionSummary | null>(null);
  const [contacts, setContacts] = useState<ContactSummary[]>([]);
  const [sessions, setSessions] = useState<ChatSessionSummary[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessageItem[]>([]);
  const [moments, setMoments] = useState<MomentsPage | null>(null);
  const [imageKeysResult, setImageKeysResult] = useState<DeriveImageKeysResult | null>(null);
  const [imagePathInput, setImagePathInput] = useState("");
  const [decryptedImage, setDecryptedImage] = useState<DecryptImageResult | null>(null);

  const probeSeqRef = useRef(0);
  const formRef = useRef({
    installDir,
    dataDir,
    kvcommDir,
    selectedAccountId,
    yellowAck,
  });
  formRef.current = {
    installDir,
    dataDir,
    kvcommDir,
    selectedAccountId,
    yellowAck,
  };

  useEffect(() => {
    document.documentElement.classList.toggle("dark", darkMode);
  }, [darkMode]);

  const buildCommonPaths = useCallback(
    (overrides?: { dataDir?: string; accountId?: string }) => {
      const current = formRef.current;
      const trimmedInstall = current.installDir.trim() || undefined;
      const rawData = overrides?.dataDir !== undefined ? overrides.dataDir : current.dataDir;
      const trimmedData = rawData.trim() || undefined;
      const rawAccount =
        overrides?.accountId !== undefined ? overrides.accountId : current.selectedAccountId;
      const trimmedAccount = rawAccount.trim() || undefined;
      const trimmedKv = current.kvcommDir.trim() ? [current.kvcommDir.trim()] : undefined;
      return {
        installDir: trimmedInstall,
        dataDir: trimmedData,
        accountId: trimmedAccount,
        kvcommDirs: trimmedKv,
      };
    },
    []
  );

  const refreshEnvironment = useCallback(
    async (overrides?: {
      yellowAck?: boolean;
      accountId?: string;
      dataDir?: string;
      preserveRejection?: boolean;
    }) => {
      if (!isTauriRuntime()) {
        setIpcNotice("当前为纯浏览器预览模式（未挂载 Tauri 桌面宿主）。");
        return;
      }
      const seq = ++probeSeqRef.current;
      setBusy(true);
      if (!overrides?.preserveRejection) {
        setLastRejection(null);
      }
      try {
        const paths = buildCommonPaths({
          dataDir: overrides?.dataDir,
          accountId: overrides?.accountId,
        });
        const effectiveYellowAck = overrides?.yellowAck ?? formRef.current.yellowAck;
        const [h, caps, probe] = await Promise.all([
          healthCheck(),
          getEngineCapabilities(),
          probeWindowsEnvironment({
            installDir: paths.installDir,
            dataDir: paths.dataDir,
            accountId: paths.accountId,
            kvcommDirs: paths.kvcommDirs,
            yellowRiskAcknowledged: effectiveYellowAck,
          }),
        ]);
        if (seq !== probeSeqRef.current) {
          return;
        }
        setHealth(h);
        setCapabilities(caps);
        setWinProbe(probe);
        const currentAcct = paths.accountId ?? "";
        const acctStillExists =
          currentAcct !== "" && probe.accounts.some((a) => a.accountId === currentAcct);
        if (currentAcct !== "" && !acctStillExists) {
          setSelectedAccountId("");
          formRef.current.selectedAccountId = "";
        }
        setIpcNotice(
          `已连通桌面内核 v${h.appVersion}（${h.platform}/${h.arch} · 纯磁盘只读模式 · 零接触进程）`
        );
      } catch (err) {
        if (seq !== probeSeqRef.current) {
          return;
        }
        if (isCommandError(err)) {
          setLastRejection(err);
        } else {
          setIpcNotice(`环境体检调用异常：${String(err)}`);
        }
      } finally {
        if (seq === probeSeqRef.current) {
          setBusy(false);
        }
      }
    },
    [buildCommonPaths]
  );

  useEffect(() => {
    void refreshEnvironment();
  }, [refreshEnvironment]);

  const handleCaptureKey = useCallback(
    async (cancelled = false) => {
      if (!isTauriRuntime()) return;
      if (cancelled) {
        setYellowAck(false);
        formRef.current.yellowAck = false;
      }
      setCapturing(!cancelled);
      setBusy(true);
      setLastRejection(null);
      setActionMessage(
        cancelled ? null : "已通过版本安全门禁，请在微信 4.x 中完成登录以执行一次取钥…"
      );
      try {
        const paths = buildCommonPaths();
        const res = await captureWindowsDbKey({
          installDir: paths.installDir,
          dataDir: paths.dataDir,
          accountId: paths.accountId,
          yellowRiskAcknowledged: cancelled ? false : formRef.current.yellowAck,
          userCancelled: cancelled,
          timeoutSecs: 60,
        });
        setSelectedAccountId(res.accountId);
        formRef.current.selectedAccountId = res.accountId;
        setActionMessage(
          `✅ ${res.summary}（凭据后端：${res.storageBackend}，版本：${res.wechatVersion}）`
        );
        await refreshEnvironment({
          yellowAck: formRef.current.yellowAck,
          accountId: res.accountId,
        });
      } catch (err) {
        if (isCommandError(err)) {
          setLastRejection(err);
          setActionMessage(null);
        } else {
          setActionMessage(`一次取钥调用异常：${String(err)}`);
        }
        if (cancelled) {
          await refreshEnvironment({ yellowAck: false, preserveRejection: true });
        }
      } finally {
        setCapturing(false);
        setBusy(false);
      }
    },
    [buildCommonPaths, refreshEnvironment]
  );

  const handleCancelCapture = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const res = await cancelWindowsKeyCapture();
      setActionMessage(res.message);
    } catch (err) {
      setActionMessage(`取消信号发送失败：${String(err)}`);
    }
  }, []);

  const handleSaveManualKey = useCallback(async () => {
    if (!isTauriRuntime()) return;
    setBusy(true);
    setLastRejection(null);
    setActionMessage(null);
    try {
      const paths = buildCommonPaths();
      const res = await saveAccountDbKey({
        dataDir: paths.dataDir,
        accountId: paths.accountId,
        dbKeyHex: manualKeyHex,
      });
      setManualKeyHex("");
      setActionMessage(`✅ ${res.summary}（存储于 ${res.storageBackend}）`);
      await refreshEnvironment();
    } catch (err) {
      if (isCommandError(err)) {
        setLastRejection(err);
      } else {
        setActionMessage(`校验并保存密钥异常：${String(err)}`);
      }
    } finally {
      setBusy(false);
    }
  }, [buildCommonPaths, manualKeyHex, refreshEnvironment]);

  const handleDeleteStoredKey = useCallback(async () => {
    if (!isTauriRuntime()) return;
    setBusy(true);
    setLastRejection(null);
    try {
      const paths = buildCommonPaths();
      const res = await deleteAccountDbKey({
        dataDir: paths.dataDir,
        accountId: paths.accountId,
      });
      setOfflineSummary(null);
      setContacts([]);
      setSessions([]);
      setMessages([]);
      setMoments(null);
      setActionMessage(
        res.deleted ? "已从本机加密凭据库清除该账号密钥。" : "本机凭据库中原本没有该账号的密钥。"
      );
      await refreshEnvironment();
    } catch (err) {
      if (isCommandError(err)) {
        setLastRejection(err);
      } else {
        setActionMessage(`清除凭据异常：${String(err)}`);
      }
    } finally {
      setBusy(false);
    }
  }, [buildCommonPaths, refreshEnvironment]);

  const handleLoadOfflineData = useCallback(async () => {
    if (!isTauriRuntime()) return;
    setBusy(true);
    setLastRejection(null);
    try {
      const paths = buildCommonPaths();
      const summary = await openOfflineSession({
        dataDir: paths.dataDir,
        accountId: paths.accountId,
      });
      const [contactRows, sessionRows, momentPage] = await Promise.all([
        listContacts({ dataDir: paths.dataDir, accountId: paths.accountId, limit: 100 }),
        listSessions({ dataDir: paths.dataDir, accountId: paths.accountId, limit: 50 }),
        listMoments({ dataDir: paths.dataDir, accountId: paths.accountId, limit: 30 }),
      ]);
      setOfflineSummary(summary);
      setContacts(contactRows);
      setSessions(sessionRows);
      setMoments(momentPage);
      if (sessionRows.length > 0) {
        const firstId = sessionRows[0].username;
        setActiveSessionId(firstId);
        const msgRows = await listMessages({
          dataDir: paths.dataDir,
          accountId: paths.accountId,
          sessionId: firstId,
          limit: 50,
        });
        setMessages(msgRows);
      } else {
        setActiveSessionId(null);
        setMessages([]);
      }
      setActionMessage(
        `✅ 离线只读验通（零接触微信进程）：${summary.contactCount} 联系人 / ${summary.sessionCount} 会话 / ${summary.momentCount} 朋友圈`
      );
    } catch (err) {
      if (isCommandError(err)) {
        setLastRejection(err);
      } else {
        setActionMessage(`离线只读加载异常：${String(err)}`);
      }
    } finally {
      setBusy(false);
    }
  }, [buildCommonPaths]);

  const handleSelectSession = useCallback(
    async (sessionId: string) => {
      if (!isTauriRuntime()) return;
      setActiveSessionId(sessionId);
      setBusy(true);
      setLastRejection(null);
      try {
        const paths = buildCommonPaths();
        const rows = await listMessages({
          dataDir: paths.dataDir,
          accountId: paths.accountId,
          sessionId,
          limit: 50,
        });
        setMessages(rows);
      } catch (err) {
        if (isCommandError(err)) {
          setLastRejection(err);
        }
      } finally {
        setBusy(false);
      }
    },
    [buildCommonPaths]
  );

  const handleDeriveImageKeys = useCallback(async () => {
    if (!isTauriRuntime()) return;
    setBusy(true);
    setLastRejection(null);
    try {
      const paths = buildCommonPaths();
      const res = await deriveImageKeys({
        dataDir: paths.dataDir,
        accountId: paths.accountId,
        kvcommDirs: paths.kvcommDirs,
      });
      setImageKeysResult(res);
      setActionMessage(
        `✅ 纯硬盘图片密钥推导完成（校验方式：${res.verification}，零接触微信进程，已加密存入凭据库）`
      );
      await refreshEnvironment();
    } catch (err) {
      if (isCommandError(err)) {
        setLastRejection(err);
      } else {
        setActionMessage(`图片密钥推导异常：${String(err)}`);
      }
    } finally {
      setBusy(false);
    }
  }, [buildCommonPaths, refreshEnvironment]);

  const handleDecryptSampleImage = useCallback(async () => {
    if (!isTauriRuntime() || !imagePathInput.trim()) return;
    setBusy(true);
    setLastRejection(null);
    try {
      const paths = buildCommonPaths();
      const res = await decryptImageFile({
        dataDir: paths.dataDir,
        accountId: paths.accountId,
        imagePath: imagePathInput.trim(),
        autoDerive: true,
        kvcommDirs: paths.kvcommDirs,
        includePreviewDataUrl: true,
      });
      setDecryptedImage(res);
      setActionMessage(
        `✅ 图片纯内存解密成功（${res.mimeType}，${res.byteLength} 字节，原 .dat 文件未改动）`
      );
    } catch (err) {
      if (isCommandError(err)) {
        setLastRejection(err);
      } else {
        setActionMessage(`图片解密异常：${String(err)}`);
      }
    } finally {
      setBusy(false);
    }
  }, [buildCommonPaths, imagePathInput]);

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

  const currentState: RuntimeReadinessState = winProbe?.state ?? health?.state ?? "env_unready";
  const badge = STATE_LABELS[currentState];
  const versionLevel: VersionGateLevel = winProbe?.versionGate.level ?? "red";
  const light = TRAFFIC_LIGHT[versionLevel];

  return (
    <Tabs.Root
      value={activeTab}
      onValueChange={(value) => setActiveTab(value as NavSection)}
      orientation="vertical"
      className="flex h-screen w-screen overflow-hidden"
    >
      {/* 左侧四栏磨砂导航 */}
      <aside
        className="flex w-64 shrink-0 flex-col justify-between border-r p-5 backdrop-blur-xl"
        style={{
          backgroundColor: "var(--xpa-surface)",
          borderColor: "var(--xpa-border)",
        }}
      >
        <div>
          <div className="mb-6">
            <div className="flex items-center gap-2">
              <span className="inline-flex h-8 w-8 items-center justify-center rounded-xl bg-teal-600 text-sm font-semibold text-white shadow-sm">
                私
              </span>
              <div>
                <h1 className="text-base font-semibold tracking-tight">线索 AI 私域助手</h1>
                <p className="text-xs" style={{ color: "var(--xpa-muted)" }}>
                  100% 本地只读 · 零上传
                </p>
              </div>
            </div>
          </div>

          <Tabs.List className="flex flex-col gap-1.5" aria-label="主导航">
            {NAV_ITEMS.map((item) => (
              <Tabs.Trigger
                key={item.value}
                value={item.value}
                className="group flex flex-col items-start rounded-xl px-3.5 py-2.5 text-left transition-colors data-[state=active]:bg-teal-600/12 data-[state=active]:text-teal-700 dark:data-[state=active]:text-teal-300"
              >
                <span className="text-sm font-medium">{item.label}</span>
                <span className="text-xs" style={{ color: "var(--xpa-muted)" }}>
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
            className="w-full rounded-xl border px-3 py-2 text-xs font-medium transition-colors hover:bg-black/5 dark:hover:bg-white/5"
            style={{ borderColor: "var(--xpa-border)" }}
          >
            切换为{darkMode ? "清爽浅色" : "深色磨砂"}主题
          </button>
          <p className="text-[11px] leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
            开源透明 · MIT 协议 · 零进程注入
          </p>
        </div>
      </aside>

      {/* 右侧主视图 */}
      <main className="flex-1 overflow-y-auto p-8">
        <Tabs.Content value="overview" className="mx-auto max-w-4xl space-y-5 outline-none">
          {/* 顶部环境与红黄绿安全门禁总览 */}
          <section
            className="rounded-2xl border p-6 shadow-sm backdrop-blur-md"
            style={{
              backgroundColor: "var(--xpa-surface-strong)",
              borderColor: "var(--xpa-border)",
            }}
          >
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="text-xl font-semibold tracking-tight">Windows 微信 4.x 安全接入体检</h2>
                  <span
                    className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${badge.badgeClass}`}
                  >
                    {badge.title}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${light.badgeClass}`}
                  >
                    <span className={`h-2 w-2 rounded-full ${light.dotClass}`} />
                    {light.label}
                  </span>
                </div>
                <p className="mt-2 text-sm" style={{ color: "var(--xpa-muted)" }}>
                  {winProbe?.summary ?? health?.summary ?? badge.hint}
                </p>
                <p className="mt-1 text-xs" style={{ color: "var(--xpa-muted)" }}>
                  {ipcNotice}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void refreshEnvironment()}
                  className="rounded-xl bg-teal-600 px-3.5 py-2 text-xs font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-50"
                >
                  纯磁盘重新体检
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleTestGuardRejection()}
                  className="rounded-xl border px-3.5 py-2 text-xs font-medium transition-colors hover:bg-black/5 dark:hover:bg-white/5 disabled:opacity-50"
                  style={{ borderColor: "var(--xpa-border)" }}
                >
                  验证异常拦截回执
                </button>
              </div>
            </div>

            {winProbe && (
              <div
                className="mt-4 rounded-xl border p-4 text-xs"
                style={{ borderColor: "var(--xpa-border)" }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold">
                    版本检定：{winProbe.versionGate.detectedVersion ?? "未检测到"}（来源：
                    {winProbe.versionSource} · 接触进程：{winProbe.processTouched ? "是" : "否"}）
                  </span>
                  <span style={{ color: "var(--xpa-muted)" }}>
                    凭据库：{winProbe.storageBackend}
                  </span>
                </div>
                <p className="mt-1.5">{winProbe.versionGate.reason}</p>
                <p className="mt-1" style={{ color: "var(--xpa-muted)" }}>
                  {winProbe.versionGate.greenPolicySummary}
                </p>

                {winProbe.versionGate.requiresConfirmation && (
                  <div className="mt-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3">
                    <label className="flex cursor-pointer items-center gap-2 text-xs font-medium">
                      <input
                        type="checkbox"
                        checked={yellowAck}
                        onChange={(e) => {
                          const next = e.target.checked;
                          setYellowAck(next);
                          void refreshEnvironment({ yellowAck: next });
                        }}
                      />
                      我已知晓该 4.x 版本尚未进入实机验证绿灯清单，显式确认风险后执行一次取钥
                    </label>
                    <div className="mt-2 flex gap-2">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleCaptureKey(true)}
                        className="rounded-lg border px-2.5 py-1 text-xs"
                        style={{ borderColor: "var(--xpa-border)" }}
                      >
                        取消并安全退出
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            <div className="mt-4 grid gap-3 sm:grid-cols-4">
              {(Object.keys(STATE_LABELS) as RuntimeReadinessState[]).map((stateKey) => {
                const info = STATE_LABELS[stateKey];
                const isActive = currentState === stateKey;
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

          {/* 一次取钥 + 本机加密持久化 + 离线只读与纯硬盘图片验证 */}
          <section
            className="space-y-4 rounded-2xl border p-5 backdrop-blur-md"
            style={{
              backgroundColor: "var(--xpa-surface-strong)",
              borderColor: "var(--xpa-border)",
            }}
          >
            <h3 className="text-sm font-semibold">一次取钥、本机凭据库与离线只读控制台</h3>

            <div className="grid gap-3 text-xs sm:grid-cols-3">
              <label className="flex flex-col gap-1">
                <span style={{ color: "var(--xpa-muted)" }}>可选自定义微信安装目录</span>
                <input
                  value={installDir}
                  onChange={(e) => setInstallDir(e.target.value)}
                  placeholder="留空则自动纯磁盘探测"
                  className="rounded-lg border bg-transparent px-2.5 py-1.5"
                  style={{ borderColor: "var(--xpa-border)" }}
                />
              </label>
              <label className="flex flex-col gap-1">
                <span style={{ color: "var(--xpa-muted)" }}>可选自定义 xwechat_files 目录</span>
                <input
                  value={dataDir}
                  onChange={(e) => {
                    setDataDir(e.target.value);
                    setSelectedAccountId("");
                    formRef.current.selectedAccountId = "";
                  }}
                  placeholder="留空则自动探测"
                  className="rounded-lg border bg-transparent px-2.5 py-1.5"
                  style={{ borderColor: "var(--xpa-border)" }}
                />
              </label>
              <label className="flex flex-col gap-1">
                <span style={{ color: "var(--xpa-muted)" }}>目标账号</span>
                <select
                  value={selectedAccountId}
                  onChange={(e) => {
                    const next = e.target.value;
                    setSelectedAccountId(next);
                    formRef.current.selectedAccountId = next;
                    void refreshEnvironment({ accountId: next });
                  }}
                  className="rounded-lg border bg-transparent px-2.5 py-1.5"
                  style={{ borderColor: "var(--xpa-border)" }}
                >
                  <option value="">自动匹配当前登录/已有密钥账号（推荐）</option>
                  {(winProbe?.accounts ?? []).map((acct) => (
                    <option key={acct.accountId} value={acct.accountId}>
                      {acct.accountId}（{acct.hasStoredDbKey ? "已有密钥" : "待取钥"}）
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleCaptureKey(false)}
                className="rounded-xl bg-teal-600 px-3.5 py-2 text-xs font-medium text-white disabled:opacity-50"
              >
                {capturing ? "等待微信登录取钥中…" : "一次取钥并加密存入本机凭据库"}
              </button>
              {capturing && (
                <button
                  type="button"
                  onClick={() => void handleCancelCapture()}
                  className="rounded-xl border border-rose-500/40 px-3.5 py-2 text-xs font-medium text-rose-600 dark:text-rose-300"
                >
                  取消本次取钥
                </button>
              )}
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleLoadOfflineData()}
                className="rounded-xl border px-3.5 py-2 text-xs font-medium disabled:opacity-50"
                style={{ borderColor: "var(--xpa-border)" }}
              >
                纯离线只读打开（可关掉微信实测）
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleDeriveImageKeys()}
                className="rounded-xl border px-3.5 py-2 text-xs font-medium disabled:opacity-50"
                style={{ borderColor: "var(--xpa-border)" }}
              >
                纯硬盘推导图片密钥
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleDeleteStoredKey()}
                className="rounded-xl border px-3.5 py-2 text-xs font-medium text-rose-600 dark:text-rose-300 disabled:opacity-50"
                style={{ borderColor: "var(--xpa-border)" }}
              >
                清除本机凭据
              </button>
            </div>

            <div className="grid gap-3 pt-1 text-xs sm:grid-cols-2">
              <div className="flex gap-2">
                <input
                  type="password"
                  value={manualKeyHex}
                  onChange={(e) => setManualKeyHex(e.target.value)}
                  placeholder="手动导入/校验 64 位十六进制密钥（不回显）"
                  className="flex-1 rounded-lg border bg-transparent px-2.5 py-1.5"
                  style={{ borderColor: "var(--xpa-border)" }}
                />
                <button
                  type="button"
                  disabled={busy || !manualKeyHex.trim()}
                  onClick={() => void handleSaveManualKey()}
                  className="rounded-lg border px-3 py-1.5 font-medium disabled:opacity-50"
                  style={{ borderColor: "var(--xpa-border)" }}
                >
                  校验并保存
                </button>
              </div>
              <div className="flex gap-2">
                <input
                  value={kvcommDir}
                  onChange={(e) => setKvcommDir(e.target.value)}
                  placeholder="可选自定义 kvcomm 目录（留空走默认路径）"
                  className="flex-1 rounded-lg border bg-transparent px-2.5 py-1.5"
                  style={{ borderColor: "var(--xpa-border)" }}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <input
                value={imagePathInput}
                onChange={(e) => setImagePathInput(e.target.value)}
                placeholder="输入账号目录内 .dat 相对路径以验证纯硬盘解密"
                className="min-w-64 flex-1 rounded-lg border bg-transparent px-2.5 py-1.5"
                style={{ borderColor: "var(--xpa-border)" }}
              />
              <button
                type="button"
                disabled={busy || !imagePathInput.trim()}
                onClick={() => void handleDecryptSampleImage()}
                className="rounded-lg border px-3 py-1.5 font-medium disabled:opacity-50"
                style={{ borderColor: "var(--xpa-border)" }}
              >
                纯内存解密测试图片
              </button>
            </div>

            {offlineSummary && (
              <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs">
                <div className="font-semibold text-emerald-700 dark:text-emerald-300">
                  离线只读会话就绪（账号：{offlineSummary.accountId} · 接触进程：
                  {offlineSummary.processTouched ? "是" : "否"}）
                </div>
                <p className="mt-1">
                  联系人 {offlineSummary.contactCount} 个 · 会话 {offlineSummary.sessionCount} 个 ·
                  朋友圈 {offlineSummary.momentCount} 条 · 图片密钥：
                  {offlineSummary.hasImageKeys ? "已缓存" : "未推导"}
                </p>
              </div>
            )}

            {imageKeysResult && (
              <div className="rounded-xl border border-teal-500/30 bg-teal-500/10 p-3 text-xs">
                纯硬盘图片密钥已缓存：{imageKeysResult.verification}（来源文件{" "}
                {imageKeysResult.sourcesCount} 个 · 接触进程：
                {imageKeysResult.processTouched ? "是" : "否"}）
              </div>
            )}

            {decryptedImage && (
              <div
                className="flex flex-wrap items-center gap-4 rounded-xl border p-3 text-xs"
                style={{ borderColor: "var(--xpa-border)" }}
              >
                {decryptedImage.previewDataUrl && (
                  <img
                    src={decryptedImage.previewDataUrl}
                    alt="解密图片预览"
                    className="h-20 w-20 rounded-lg border object-cover"
                    style={{ borderColor: "var(--xpa-border)" }}
                  />
                )}
                <div className="space-y-1">
                  <div className="font-semibold">
                    纯内存解密成功：{decryptedImage.mimeType}（{decryptedImage.byteLength} 字节）
                  </div>
                  <div style={{ color: "var(--xpa-muted)" }}>
                    SHA-256：{decryptedImage.sha256Hex.slice(0, 24)}… · 原文件零修改：
                    {decryptedImage.sourceUntouched ? "已确认" : "未确认"}
                  </div>
                </div>
              </div>
            )}

            {actionMessage && (
              <div className="rounded-xl border border-sky-500/30 bg-sky-500/10 p-3 text-xs">
                {actionMessage}
              </div>
            )}
          </section>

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
                  Windows x64 一次取钥模块：{capabilities.windowsDbKeySupported ? "本机可用" : "非当前平台"}
                </li>
                <li>本机加密凭据库后端：{capabilities.credentialBackend}</li>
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

        <Tabs.Content value="chats" className="mx-auto max-w-4xl space-y-4 outline-none">
          <div
            className="rounded-2xl border p-6"
            style={{
              backgroundColor: "var(--xpa-surface-strong)",
              borderColor: "var(--xpa-border)",
            }}
          >
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-semibold">聊天记录（离线只读预览）</h2>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleLoadOfflineData()}
                className="rounded-xl bg-teal-600 px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
              >
                刷新离线会话
              </button>
            </div>
            {sessions.length === 0 ? (
              <p className="mt-3 text-sm" style={{ color: "var(--xpa-muted)" }}>
                尚未加载离线会话。请在「概览」完成一次取钥后点击「纯离线只读打开」（即使关闭微信也可浏览）。
              </p>
            ) : (
              <div className="mt-4 grid gap-4 sm:grid-cols-3">
                <div className="space-y-1.5">
                  <div className="text-xs font-semibold" style={{ color: "var(--xpa-muted)" }}>
                    最近会话（{sessions.length}） / 联系人（{contacts.length}）
                  </div>
                  {sessions.map((s) => (
                    <button
                      key={s.username}
                      type="button"
                      onClick={() => void handleSelectSession(s.username)}
                      className={`w-full rounded-xl border p-2.5 text-left text-xs ${
                        activeSessionId === s.username ? "border-teal-500 bg-teal-500/10" : ""
                      }`}
                      style={{
                        borderColor:
                          activeSessionId === s.username ? undefined : "var(--xpa-border)",
                      }}
                    >
                      <div className="font-medium">{s.displayName}</div>
                      <div className="mt-0.5 truncate" style={{ color: "var(--xpa-muted)" }}>
                        {s.summary || "（无摘要）"}
                      </div>
                    </button>
                  ))}
                </div>
                <div className="space-y-2 sm:col-span-2">
                  <div className="text-xs font-semibold" style={{ color: "var(--xpa-muted)" }}>
                    会话消息（{messages.length} 条）
                  </div>
                  <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
                    {messages.map((m) => (
                      <div
                        key={`${m.localId}-${m.serverId}`}
                        className="rounded-xl border p-2.5 text-xs"
                        style={{ borderColor: "var(--xpa-border)" }}
                      >
                        <div className="flex justify-between gap-2">
                          <span className="font-semibold">
                            {m.isSend ? "[我]" : `[${m.senderName}]`}
                          </span>
                          <span style={{ color: "var(--xpa-muted)" }}>
                            {formatUnixTime(m.createTime)}
                          </span>
                        </div>
                        <p className="mt-1 whitespace-pre-wrap">{m.parsedContent}</p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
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
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-semibold">朋友圈（离线只读预览）</h2>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleLoadOfflineData()}
                className="rounded-xl bg-teal-600 px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
              >
                刷新离线朋友圈
              </button>
            </div>
            {!moments || moments.posts.length === 0 ? (
              <p className="mt-3 text-sm" style={{ color: "var(--xpa-muted)" }}>
                尚未加载离线朋友圈。完成一次取钥后，即使彻底关闭微信也可只读查看朋友圈条目。
              </p>
            ) : (
              <div className="mt-4 space-y-3">
                {moments.posts.map((post) => (
                  <article
                    key={post.tid}
                    className="rounded-xl border p-4 text-xs"
                    style={{ borderColor: "var(--xpa-border)" }}
                  >
                    <div className="flex justify-between gap-2">
                      <span className="font-semibold">{post.nickname || post.username}</span>
                      <span style={{ color: "var(--xpa-muted)" }}>
                        {formatUnixTime(post.createTime)}
                      </span>
                    </div>
                    <p className="mt-1.5 whitespace-pre-wrap text-sm">
                      {post.contentDesc || "（纯图片/媒体动态）"}
                    </p>
                    <div className="mt-2 flex flex-wrap gap-3" style={{ color: "var(--xpa-muted)" }}>
                      <span>媒体：{post.media.length} 项</span>
                      <span>点赞：{post.likes.length}</span>
                      <span>评论：{post.comments.length}</span>
                    </div>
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
            <h2 className="text-lg font-semibold">WorkBuddy 资产包导出（切片 5 落地）</h2>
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
