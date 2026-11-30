import { type ChangeEvent, useCallback, useEffect, useRef, useState } from "react";
import {
  type CommandError,
  type DirectoryProbeResult,
  type ImportLocalKeysResponse,
  type KeychainStatusResponse,
  clearSavedKeychainKeys,
  getSavedKeychainStatus,
  importLocalDbKeys,
  isCommandError,
  isTauriRuntime,
  openMacosFullDiskAccessSettings,
  probeMacosWechatAccess,
} from "../lib/ipc";

interface MacAccessWizardProps {
  platform: string;
  onReadyChange?: (ready: boolean, accountDirName: string | null) => void;
}

const PROBE_STATUS_META: Record<
  DirectoryProbeResult["status"],
  { label: string; dotClass: string }
> = {
  readable: { label: "权限已生效（绿灯）", dotClass: "bg-emerald-500" },
  permission_denied: { label: "需授予完全磁盘访问权限", dotClass: "bg-amber-500" },
  not_found: { label: "未检测到微信数据目录", dotClass: "bg-amber-500" },
  timed_out: { label: "5 秒防挂死超时拦截", dotClass: "bg-rose-500" },
  io_error: { label: "目录体检异常", dotClass: "bg-rose-500" },
};

export function MacAccessWizard({ platform, onReadyChange }: MacAccessWizardProps) {
  const isMacPlatform = platform === "macos";
  const [probe, setProbe] = useState<DirectoryProbeResult | null>(null);
  const [probing, setProbing] = useState(false);
  const probingRef = useRef(false);
  const [autoPoll, setAutoPoll] = useState(true);
  const [settingsFeedback, setSettingsFeedback] = useState<string | null>(null);

  const [selectedAccount, setSelectedAccount] = useState<string>("");
  const [keyInput, setKeyInput] = useState<string>("");
  const [loadedFileName, setLoadedFileName] = useState<string | null>(null);
  const [saveToKeychain, setSaveToKeychain] = useState(true);
  const [importing, setImporting] = useState(false);
  const [importResult, setImportResult] = useState<ImportLocalKeysResponse | null>(null);
  const [keychainStatus, setKeychainStatus] = useState<KeychainStatusResponse | null>(null);
  const [wizardError, setWizardError] = useState<CommandError | null>(null);

  const runProbe = useCallback(async () => {
    if (!isTauriRuntime() || !isMacPlatform || probingRef.current) {
      return;
    }
    probingRef.current = true;
    setProbing(true);
    try {
      const result = await probeMacosWechatAccess({ timeoutMs: 5000 });
      setProbe(result);
      if (result.status === "readable") {
        setAutoPoll(false);
        setSelectedAccount((prev) => {
          if (prev) return prev;
          return result.discoveredAccounts[0]?.accountDirName ?? "";
        });
      }
    } catch (err) {
      if (isCommandError(err)) {
        setWizardError(err);
      }
    } finally {
      probingRef.current = false;
      setProbing(false);
    }
  }, [isMacPlatform]);

  // 初次进入自动执行 5 秒防挂死体检（仅 macOS 端触发）
  useEffect(() => {
    if (!isMacPlatform) {
      return;
    }
    void runProbe();
  }, [isMacPlatform, runProbe]);

  // 权限尚未生效时在上一次体检结束后间隔 3 秒串行复检（严禁重叠并发探测），授权后自动亮绿灯进入下一步
  useEffect(() => {
    if (!isTauriRuntime() || !isMacPlatform || !autoPoll || probing) {
      return;
    }
    if (probe?.status === "readable") {
      return;
    }
    const timer = window.setTimeout(() => {
      void runProbe();
    }, 3000);
    return () => window.clearTimeout(timer);
  }, [autoPoll, isMacPlatform, probe?.status, probing, runProbe]);

  // 选中账号变化时查询 macOS Keychain 是否已有持久化的验证密钥
  useEffect(() => {
    if (!isTauriRuntime() || !isMacPlatform || probe?.status !== "readable") {
      return;
    }
    let cancelled = false;
    const slot = selectedAccount || "default";
    void getSavedKeychainStatus(slot).then((status) => {
      if (!cancelled) {
        setKeychainStatus(status);
        onReadyChange?.(status.hasSavedKey, selectedAccount || null);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [isMacPlatform, onReadyChange, probe?.status, selectedAccount]);

  const handleOpenSettings = useCallback(async () => {
    setWizardError(null);
    setSettingsFeedback(null);
    if (!isTauriRuntime()) {
      setSettingsFeedback("请在 macOS 桌面应用窗口中点击以跳转系统设置。");
      return;
    }
    try {
      const res = await openMacosFullDiskAccessSettings();
      setSettingsFeedback(res.message);
      setAutoPoll(true);
    } catch (err) {
      if (isCommandError(err)) {
        setWizardError(err);
      } else {
        setSettingsFeedback(`跳转失败：${String(err)}`);
      }
    }
  }, []);

  const handleFileChange = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    setLoadedFileName(file.name);
    setWizardError(null);
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") {
        setKeyInput(reader.result);
      }
    };
    reader.readAsText(file, "utf-8");
  }, []);

  const handleImportKeys = useCallback(async () => {
    setWizardError(null);
    setImportResult(null);
    if (!isTauriRuntime()) {
      setWizardError({
        code: "ENV_UNREADY",
        state: "env_unready",
        message: "纯浏览器预览模式无法调用本机 SQLCipher 校验与 Keychain。",
        recoverable: true,
        nextAction: "请通过桌面端窗口导入本地密钥文件。",
      });
      return;
    }
    setImporting(true);
    try {
      const res = await importLocalDbKeys({
        keyText: keyInput,
        accountDirName: selectedAccount || null,
        saveToKeychain,
      });
      setImportResult(res);
      setKeyInput("");
      const kc = await getSavedKeychainStatus(res.accountSlot);
      setKeychainStatus(kc);
      onReadyChange?.(true, selectedAccount || null);
    } catch (err) {
      if (isCommandError(err)) {
        setWizardError(err);
      } else {
        setWizardError({
          code: "KEY_IMPORT_ERROR",
          state: "key_missing_or_invalid",
          message: `导入核验异常：${String(err)}`,
          recoverable: true,
          nextAction: "请确认密钥格式正确并属于当前微信账号。",
        });
      }
    } finally {
      setImporting(false);
    }
  }, [keyInput, onReadyChange, saveToKeychain, selectedAccount]);

  const handleClearKeychain = useCallback(async () => {
    if (!isTauriRuntime() || !isMacPlatform) return;
    setWizardError(null);
    const slot = selectedAccount || "default";
    try {
      await clearSavedKeychainKeys(slot);
      setImportResult(null);
      const kc = await getSavedKeychainStatus(slot);
      setKeychainStatus(kc);
      onReadyChange?.(false, selectedAccount || null);
    } catch (err) {
      if (isCommandError(err)) {
        setWizardError(err);
      } else {
        setWizardError({
          code: "KEYCHAIN_DELETE_FAILED",
          state: "key_missing_or_invalid",
          message: `清除 Keychain 密钥失败：${String(err)}`,
          recoverable: true,
          nextAction: "请确认系统登录钥匙串已解锁后重试。",
        });
      }
    }
  }, [isMacPlatform, onReadyChange, selectedAccount]);

  if (isTauriRuntime() && !isMacPlatform) {
    return null;
  }

  const step1Done = probe?.status === "readable";
  const step3Done = Boolean(importResult || keychainStatus?.hasSavedKey);
  const probeMeta = probe ? PROBE_STATUS_META[probe.status] : null;

  return (
    <section
      className="rounded-2xl border p-5 backdrop-blur-md"
      style={{
        backgroundColor: "var(--xpa-surface-strong)",
        borderColor: "var(--xpa-border)",
      }}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold">
            苹果端零命令行接入向导（3 步权限体检 + 本地密钥导入）
          </h3>
          <p className="mt-1 text-xs" style={{ color: "var(--xpa-muted)" }}>
            100% 本地只读路线：独立子进程 5 秒防挂死探测，不注入微信进程、不读取微信内存。
          </p>
        </div>
        {probeMeta && (
          <div className="inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium">
            <span className={`h-2 w-2 rounded-full ${probeMeta.dotClass}`} />
            <span>{probeMeta.label}</span>
          </div>
        )}
      </div>

      <div className="mt-4 grid gap-3 md:grid-cols-3">
        {/* 第 1 步：5 秒防挂死体检 */}
        <div
          className={`rounded-xl border p-4 ${step1Done ? "border-emerald-500/40 bg-emerald-500/5" : ""}`}
          style={!step1Done ? { borderColor: "var(--xpa-border)" } : undefined}
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold">第 1 步 · 自动 5 秒防挂死体检</span>
            <span className="text-[11px] font-mono opacity-75">
              {probe ? `${probe.elapsedMs}ms` : "待体检"}
            </span>
          </div>
          <p className="mt-2 text-xs leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
            {probe
              ? probe.summary
              : "正在独立子进程中探测微信 4.x 容器目录可读性，超时 5 秒自动熔断不卡界面。"}
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={probing}
              onClick={() => void runProbe()}
              className="rounded-lg border px-2.5 py-1 text-xs font-medium disabled:opacity-50"
              style={{ borderColor: "var(--xpa-border)" }}
            >
              {probing ? "体检中…" : "重新体检"}
            </button>
            {!step1Done && (
              <label className="inline-flex items-center gap-1.5 text-[11px] opacity-80">
                <input
                  type="checkbox"
                  checked={autoPoll}
                  onChange={(e) => setAutoPoll(e.target.checked)}
                />
                自动轮询亮绿灯
              </label>
            )}
          </div>
        </div>

        {/* 第 2 步：一键直达完全磁盘访问权限 */}
        <div
          className={`rounded-xl border p-4 ${step1Done ? "border-emerald-500/40 bg-emerald-500/5" : ""}`}
          style={!step1Done ? { borderColor: "var(--xpa-border)" } : undefined}
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold">第 2 步 · 授予完全磁盘访问权限</span>
            <span className="text-[11px] opacity-75">{step1Done ? "已通过" : "图文引导"}</span>
          </div>
          <ol className="mt-2 list-inside list-decimal space-y-1 text-xs" style={{ color: "var(--xpa-muted)" }}>
            <li>点击下方按钮直达系统设置「完全磁盘访问权限」。</li>
            <li>在右侧列表开启「线索 AI 私域助手」开关。</li>
            <li>返回本窗口，后台轮询通过后自动亮绿灯进入下一步。</li>
          </ol>
          <div className="mt-3">
            <button
              type="button"
              onClick={() => void handleOpenSettings()}
              disabled={platform !== "macos" && isTauriRuntime()}
              className="rounded-lg bg-teal-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-teal-700 disabled:opacity-50"
            >
              一键打开系统设置
            </button>
            {settingsFeedback && (
              <p className="mt-1.5 text-[11px]" style={{ color: "var(--xpa-muted)" }}>
                {settingsFeedback}
              </p>
            )}
          </div>
        </div>

        {/* 第 3 步：本地密钥导入 + Keychain */}
        <div
          className={`rounded-xl border p-4 ${step3Done ? "border-emerald-500/40 bg-emerald-500/5" : ""}`}
          style={!step3Done ? { borderColor: "var(--xpa-border)" } : undefined}
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold">第 3 步 · 导入本地密钥文件</span>
            <span className="text-[11px] opacity-75">
              {step3Done ? "已加密入库" : "支持 64 位/JSON"}
            </span>
          </div>
          <p className="mt-2 text-xs leading-relaxed" style={{ color: "var(--xpa-muted)" }}>
            支持导入单一 64 位十六进制主密钥或分库映射 <code className="font-mono">wechat-keys.json</code>
            ，按页只读验证通过后加密写入 macOS Keychain。
          </p>
          {keychainStatus?.hasSavedKey && (
            <div className="mt-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2 text-[11px] text-emerald-700 dark:text-emerald-300">
              Keychain 已就绪（{keychainStatus.keyCount} 条密钥 · 来源 {keychainStatus.source}）
              <button
                type="button"
                onClick={() => void handleClearKeychain()}
                className="ml-2 underline"
              >
                清除
              </button>
            </div>
          )}
        </div>
      </div>

      {/* 本地密钥导入表单区 */}
      <div
        className="mt-4 rounded-xl border p-4"
        style={{ borderColor: "var(--xpa-border)" }}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-semibold">导入并按页核验本地密钥（绝不落盘明文、绝不回显密钥）</div>
          <label className="cursor-pointer rounded-lg border px-2.5 py-1 text-xs font-medium" style={{ borderColor: "var(--xpa-border)" }}>
            选择密钥文件（.json / .txt）
            <input
              type="file"
              accept=".json,.txt,application/json,text/plain"
              onChange={handleFileChange}
              className="hidden"
            />
          </label>
        </div>

        {probe && probe.discoveredAccounts.length > 0 && (
          <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
            <span style={{ color: "var(--xpa-muted)" }}>目标本地账号：</span>
            <select
              value={selectedAccount}
              onChange={(e) => setSelectedAccount(e.target.value)}
              className="rounded-lg border bg-transparent px-2.5 py-1 text-xs"
              style={{ borderColor: "var(--xpa-border)" }}
            >
              {probe.discoveredAccounts.map((acc) => (
                <option key={acc.accountDirName} value={acc.accountDirName}>
                  {acc.maskedLabel}
                  {acc.hasSnsDb ? " · 含朋友圈库" : ""}
                  {acc.hasSnsImgCache ? " · 含本地原图缓存" : ""}
                </option>
              ))}
            </select>
          </div>
        )}

        <textarea
          rows={3}
          value={keyInput}
          onChange={(e) => setKeyInput(e.target.value)}
          placeholder='粘贴 64 位十六进制主密钥，或粘贴 wechat-keys.json（支持 sns/sns.db、contact/contact.db、message/message_*.db）'
          className="mt-3 w-full rounded-lg border bg-transparent p-2.5 font-mono text-xs outline-none focus:ring-2 focus:ring-teal-500/40"
          style={{ borderColor: "var(--xpa-border)" }}
        />

        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 text-xs">
            <label className="inline-flex items-center gap-1.5">
              <input
                type="checkbox"
                checked={saveToKeychain}
                onChange={(e) => setSaveToKeychain(e.target.checked)}
              />
              验证通过后加密保存至 macOS Keychain
            </label>
            {loadedFileName && (
              <span className="opacity-70">已载入文件：{loadedFileName}</span>
            )}
          </div>
          <button
            type="button"
            disabled={importing || !keyInput.trim()}
            onClick={() => void handleImportKeys()}
            className="rounded-lg bg-teal-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-teal-700 disabled:opacity-50"
          >
            {importing ? "只读核验中…" : "核验密钥并开启只读连接"}
          </button>
        </div>

        {importResult && (
          <div className="mt-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-700 dark:text-emerald-300">
            <div className="font-semibold">{importResult.summary}</div>
            <div className="mt-1 opacity-85">
              已按页只读验证数据库：{importResult.verifiedDatabases.join("、")}
            </div>
          </div>
        )}

        {wizardError && (
          <div
            className="mt-3 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300"
            role="alert"
          >
            <div className="font-semibold">
              {wizardError.code}（{wizardError.state}）
            </div>
            <p className="mt-1">{wizardError.message}</p>
            <p className="mt-1 opacity-85">下一步：{wizardError.nextAction}</p>
          </div>
        )}
      </div>
    </section>
  );
}
