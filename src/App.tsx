import { useCallback, useEffect, useMemo, useState } from "react";
import * as Tabs from "@radix-ui/react-tabs";
import {
  type CommandError,
  type EngineCapabilities,
  type HealthCheckResponse,
  type RuntimeCheckInput,
  type RuntimeEvaluation,
  type RuntimeReadinessState,
  evaluateRuntimeState,
  getEngineCapabilities,
  healthCheck,
  isCommandError,
  isTauriRuntime,
  validateSessionRequest,
} from "./lib/ipc";
import {
  DEMO_VALID_KEY_HEX,
  detectBrowserHostPlatform,
  evaluateLocalRuntimeState,
  parseInitialUiPreset,
} from "./lib/demoScene";
import {
  DEFAULT_SELECTED_CHAT_IDS,
  DEFAULT_SELECTED_MOMENT_IDS,
  DEMO_ACCOUNT,
  DEMO_CHATS,
  DEMO_MOMENTS,
} from "./data/demoData";
import type {
  LightboxImageItem,
  NavSection,
  PlatformTarget,
} from "./types/assistant";
import { Sidebar } from "./components/Sidebar";
import { OverviewView } from "./components/OverviewView";
import { ChatsView } from "./components/ChatsView";
import { MomentsView } from "./components/MomentsView";
import { ExportView } from "./components/ExportView";
import { ImageLightbox } from "./components/ImageLightbox";

function buildScenarioInput(params: {
  platform: PlatformTarget;
  state: RuntimeReadinessState;
  versionSubMode: "red" | "yellow";
  yellowRiskAcknowledged: boolean;
  customKeyHex?: string;
}): RuntimeCheckInput {
  const { platform, state, versionSubMode, yellowRiskAcknowledged, customKeyHex } = params;

  if (state === "env_unready") {
    return {
      platform,
      dataDirExists: platform === "macos",
      fullDiskAccessGranted: platform !== "macos",
      wechatVersion: platform === "windows" ? "4.0.3.22" : null,
      yellowRiskAcknowledged: false,
      dbKeyHex: null,
    };
  }

  if (state === "version_gated") {
    return {
      platform: "windows",
      dataDirExists: true,
      fullDiskAccessGranted: true,
      wechatVersion: versionSubMode === "red" ? "3.9.12.15" : "4.2.0.1",
      yellowRiskAcknowledged: false,
      dbKeyHex: DEMO_VALID_KEY_HEX,
    };
  }

  if (state === "key_missing_or_invalid") {
    return {
      platform,
      dataDirExists: true,
      fullDiskAccessGranted: true,
      wechatVersion: platform === "windows" ? "4.0.3.22" : null,
      yellowRiskAcknowledged: false,
      dbKeyHex: customKeyHex ?? null,
    };
  }

  return {
    platform,
    dataDirExists: true,
    fullDiskAccessGranted: true,
    wechatVersion:
      platform === "windows" ? (yellowRiskAcknowledged ? "4.2.0.1" : "4.0.3.22") : null,
    yellowRiskAcknowledged,
    dbKeyHex: customKeyHex ?? DEMO_VALID_KEY_HEX,
  };
}

export function App() {
  const initialPreset = useMemo(() => {
    const search = typeof window !== "undefined" ? window.location.search : "";
    return parseInitialUiPreset(search, detectBrowserHostPlatform());
  }, []);

  const [darkMode, setDarkMode] = useState<boolean>(initialPreset.darkMode);
  const [activeTab, setActiveTab] = useState<NavSection>(initialPreset.activeTab);
  const [demoMode, setDemoMode] = useState<boolean>(initialPreset.demoMode);
  const [platform, setPlatform] = useState<PlatformTarget>(initialPreset.platform);
  const [demoState, setDemoState] = useState<RuntimeReadinessState>(initialPreset.demoState);
  const [versionSubMode, setVersionSubMode] = useState<"red" | "yellow">(
    initialPreset.versionSubMode
  );
  const [yellowRiskAcknowledged, setYellowRiskAcknowledged] = useState<boolean>(false);
  const [demoCustomKey, setDemoCustomKey] = useState<string | undefined>(undefined);

  const [health, setHealth] = useState<HealthCheckResponse | null>(null);
  const [capabilities, setCapabilities] = useState<EngineCapabilities | null>(null);
  const [demoEvaluation, setDemoEvaluation] = useState<RuntimeEvaluation>(() =>
    evaluateLocalRuntimeState(
      buildScenarioInput({
        platform: initialPreset.platform,
        state: initialPreset.demoState,
        versionSubMode: initialPreset.versionSubMode,
        yellowRiskAcknowledged: false,
      })
    )
  );
  const [ipcNotice, setIpcNotice] = useState<string>(
    initialPreset.demoMode
      ? "当前为脱敏演示数据模式（100% 本地虚拟样例，零真实隐私）"
      : "正在连接本机桌面只读内核…"
  );
  const [lastRejection, setLastRejection] = useState<CommandError | null>(null);
  const [busy, setBusy] = useState<boolean>(false);

  const [selectedChatIds, setSelectedChatIds] = useState<Set<string>>(
    () => new Set(DEFAULT_SELECTED_CHAT_IDS)
  );
  const [selectedMomentIds, setSelectedMomentIds] = useState<Set<string>>(
    () => new Set(DEFAULT_SELECTED_MOMENT_IDS)
  );
  const [exportRunning, setExportRunning] = useState<boolean>(false);

  const [lightboxItems, setLightboxItems] = useState<LightboxImageItem[]>([]);
  const [lightboxIndex, setLightboxIndex] = useState<number | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", darkMode);
  }, [darkMode]);

  const refreshHealth = useCallback(async () => {
    if (!isTauriRuntime()) {
      setIpcNotice(
        demoMode
          ? "当前为脱敏演示数据模式（纯前端零依赖预览，零云端上传）"
          : "当前为纯浏览器预览模式（未挂载桌面内核，可开启演示脱敏数据完整体验）"
      );
      return;
    }
    setBusy(true);
    try {
      const [h, caps] = await Promise.all([healthCheck(), getEngineCapabilities()]);
      setHealth(h);
      setCapabilities(caps);
      if (!demoMode) {
        setPlatform(h.platform === "macos" ? "macos" : "windows");
      }
      setIpcNotice(
        `已连通本机桌面只读内核 v${h.appVersion}（${h.platform}/${h.arch} · 100% 本地只读）`
      );
    } catch (err) {
      setIpcNotice(`自检调用异常：${String(err)}`);
    } finally {
      setBusy(false);
    }
  }, [demoMode]);

  useEffect(() => {
    void refreshHealth();
  }, [refreshHealth]);

  const syncScenarioEvaluation = useCallback(
    async (params: {
      nextPlatform: PlatformTarget;
      nextState: RuntimeReadinessState;
      nextVersionSubMode: "red" | "yellow";
      nextYellowAck: boolean;
      nextCustomKey?: string;
    }) => {
      const input = buildScenarioInput({
        platform: params.nextPlatform,
        state: params.nextState,
        versionSubMode: params.nextVersionSubMode,
        yellowRiskAcknowledged: params.nextYellowAck,
        customKeyHex: params.nextCustomKey,
      });

      if (isTauriRuntime()) {
        try {
          const remoteEval = await evaluateRuntimeState(input);
          setDemoEvaluation(remoteEval);
          return;
        } catch {
          // 降级为同构本地判定，保证演示预览不中断
        }
      }
      setDemoEvaluation(evaluateLocalRuntimeState(input));
    },
    []
  );

  useEffect(() => {
    if (!demoMode) return;
    void syncScenarioEvaluation({
      nextPlatform: platform,
      nextState: demoState,
      nextVersionSubMode: versionSubMode,
      nextYellowAck: yellowRiskAcknowledged,
      nextCustomKey: demoCustomKey,
    });
  }, [
    demoCustomKey,
    demoMode,
    demoState,
    platform,
    syncScenarioEvaluation,
    versionSubMode,
    yellowRiskAcknowledged,
  ]);

  const handleToggleDemoMode = useCallback((next: boolean) => {
    setDemoMode(next);
    setLastRejection(null);
    if (next) {
      setIpcNotice("已切换至脱敏演示数据模式（100% 虚拟样例，零真实隐私泄露）");
    } else if (!isTauriRuntime()) {
      setIpcNotice("当前为纯浏览器预览模式（未挂载桌面内核，可开启演示脱敏数据完整体验）");
    }
  }, []);

  const handleApplyDemoState = useCallback(
    (targetState: RuntimeReadinessState) => {
      setDemoMode(true);
      setLastRejection(null);
      setDemoCustomKey(undefined);
      if (targetState === "version_gated") {
        setPlatform("windows");
        setYellowRiskAcknowledged(false);
      } else if (targetState === "ready") {
        setYellowRiskAcknowledged(false);
      }
      setDemoState(targetState);
    },
    []
  );

  const handleConfirmYellowRiskDemo = useCallback(() => {
    setDemoMode(true);
    setPlatform("windows");
    setLastRejection(null);
    setDemoCustomKey(undefined);
    setYellowRiskAcknowledged(true);
    setDemoState("ready");
  }, []);

  const handleChangePlatform = useCallback(
    (nextPlatform: PlatformTarget) => {
      if (!demoMode) {
        const liveHostPlatform: PlatformTarget =
          health?.platform === "macos" ? "macos" : platform;
        if (nextPlatform === liveHostPlatform) {
          return;
        }
      }
      setDemoMode(true);
      setPlatform(nextPlatform);
      setLastRejection(null);
      if (nextPlatform === "macos" && demoState === "version_gated") {
        setDemoState("env_unready");
      }
    },
    [demoMode, demoState, health?.platform, platform]
  );

  const handleChangeVersionSubMode = useCallback((mode: "red" | "yellow") => {
    setDemoMode(true);
    setPlatform("windows");
    setVersionSubMode(mode);
    setYellowRiskAcknowledged(false);
    setDemoState("version_gated");
  }, []);

  const handleValidateKeySubmit = useCallback(
    async (candidateKey: string) => {
      setDemoMode(true);
      const input = buildScenarioInput({
        platform,
        state: "key_missing_or_invalid",
        versionSubMode,
        yellowRiskAcknowledged: true,
        customKeyHex: candidateKey,
      });

      if (isTauriRuntime()) {
        try {
          await validateSessionRequest(input);
          setLastRejection(null);
          setDemoCustomKey(candidateKey);
          setDemoState("ready");
          return;
        } catch (err) {
          if (isCommandError(err)) {
            setLastRejection(err);
          }
          setDemoCustomKey(candidateKey);
          setDemoState("key_missing_or_invalid");
          return;
        }
      }

      const localEval = evaluateLocalRuntimeState(input);
      setDemoEvaluation(localEval);
      if (localEval.state === "ready") {
        setLastRejection(null);
        setDemoCustomKey(candidateKey);
        setDemoState("ready");
      } else {
        setDemoCustomKey(candidateKey);
        setDemoState("key_missing_or_invalid");
      }
    },
    [platform, versionSubMode]
  );

  const handleTestGuardRejection = useCallback(async () => {
    const blockedInput: RuntimeCheckInput = {
      platform: "windows",
      dataDirExists: false,
      fullDiskAccessGranted: true,
      wechatVersion: "3.9.12.15",
      yellowRiskAcknowledged: false,
      dbKeyHex: "invalid-key",
    };

    if (!isTauriRuntime()) {
      setLastRejection({
        code: "ENV_UNREADY",
        state: "env_unready",
        message: "已拦截未就绪会话请求：未检测到本机微信数据目录，拒绝静默放行。",
        recoverable: true,
        nextAction: "完成本机环境探测与密钥校验后再连接，或使用脱敏演示模式预览。",
      });
      return;
    }

    setBusy(true);
    try {
      await validateSessionRequest(blockedInput);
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

  const handleToggleSelectChat = useCallback((id: string) => {
    setSelectedChatIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  }, []);

  const handleSelectRecommendedChats = useCallback(() => {
    setSelectedChatIds(new Set(DEFAULT_SELECTED_CHAT_IDS));
  }, []);

  const handleClearSelectedChats = useCallback(() => {
    setSelectedChatIds(new Set());
  }, []);

  const handleToggleSelectMoment = useCallback((id: string) => {
    setSelectedMomentIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  }, []);

  const handleOpenLightbox = useCallback((items: LightboxImageItem[], index: number) => {
    setLightboxItems(items);
    setLightboxIndex(index);
  }, []);

  const handleCloseLightbox = useCallback(() => {
    setLightboxIndex(null);
  }, []);

  const effectiveEvaluation: RuntimeEvaluation = useMemo(() => {
    if (demoMode) {
      return demoEvaluation;
    }
    if (health) {
      // Fail-Closed：实机 version_gated 若未明确判定为黄灯待确认，一律按红灯不可绕过拦截处理
      let liveVersionLevel: RuntimeEvaluation["versionLevel"] = undefined;
      if (health.state === "version_gated") {
        const isExplicitYellow =
          health.summary.includes("黄灯") ||
          health.checks.some(
            (item) => item.id === "version_gate" && item.detail.includes("黄灯")
          );
        liveVersionLevel = isExplicitYellow ? "yellow" : "red";
      }
      return {
        platform: health.platform,
        state: health.state,
        versionLevel: liveVersionLevel,
        readOnlyMode: health.readOnlyMode,
        summary: health.summary,
        nextAction: health.nextAction,
        checks: health.checks,
      };
    }
    return evaluateLocalRuntimeState({
      platform,
      dataDirExists: false,
      fullDiskAccessGranted: platform !== "macos",
      wechatVersion: null,
      yellowRiskAcknowledged: false,
      dbKeyHex: null,
    });
  }, [demoEvaluation, demoMode, health, platform]);

  const effectivePlatform: PlatformTarget = useMemo(() => {
    if (demoMode) {
      return platform;
    }
    return effectiveEvaluation.platform === "macos" ? "macos" : "windows";
  }, [demoMode, effectiveEvaluation.platform, platform]);

  const showAssetBadges = demoMode || effectiveEvaluation.state === "ready";

  const currentAccount = useMemo(
    () => ({
      ...DEMO_ACCOUNT,
      platform: effectivePlatform,
    }),
    [effectivePlatform]
  );

  return (
    <Tabs.Root
      value={activeTab}
      onValueChange={(value) => setActiveTab(value as NavSection)}
      orientation="vertical"
      className="xpa-canvas flex h-screen w-screen overflow-hidden"
    >
      <Sidebar
        activeTab={activeTab}
        darkMode={darkMode}
        onToggleDarkMode={setDarkMode}
        demoMode={demoMode}
        onToggleDemoMode={handleToggleDemoMode}
        currentState={effectiveEvaluation.state}
        selectedChatCount={showAssetBadges ? selectedChatIds.size : 0}
        selectedMomentCount={showAssetBadges ? selectedMomentIds.size : 0}
        exportRunning={exportRunning}
      />

      <main className="xpa-scroll flex-1 overflow-y-auto p-5 lg:p-6">
        <Tabs.Content value="overview" className="outline-none">
          <OverviewView
            demoMode={demoMode}
            onEnableDemoMode={() => handleToggleDemoMode(true)}
            platform={effectivePlatform}
            onChangePlatform={handleChangePlatform}
            evaluation={effectiveEvaluation}
            capabilities={capabilities}
            account={currentAccount}
            ipcNotice={ipcNotice}
            busy={busy}
            lastRejection={lastRejection}
            versionSubMode={versionSubMode}
            onChangeVersionSubMode={handleChangeVersionSubMode}
            yellowRiskAcknowledged={yellowRiskAcknowledged}
            onAcknowledgeYellowRisk={setYellowRiskAcknowledged}
            onConfirmYellowRiskDemo={handleConfirmYellowRiskDemo}
            onApplyDemoState={handleApplyDemoState}
            onValidateKeySubmit={handleValidateKeySubmit}
            onRefreshHealth={refreshHealth}
            onTestGuardRejection={handleTestGuardRejection}
            onNavigate={setActiveTab}
            selectedChatCount={selectedChatIds.size}
            selectedMomentCount={selectedMomentIds.size}
          />
        </Tabs.Content>

        <Tabs.Content value="chats" className="h-full outline-none">
          <ChatsView
            demoMode={demoMode}
            currentState={effectiveEvaluation.state}
            sessions={DEMO_CHATS}
            selectedChatIds={selectedChatIds}
            onToggleSelectChat={handleToggleSelectChat}
            onSelectRecommendedChats={handleSelectRecommendedChats}
            onClearSelectedChats={handleClearSelectedChats}
            onOpenLightbox={handleOpenLightbox}
            onNavigate={setActiveTab}
            onEnableDemoMode={() => handleToggleDemoMode(true)}
          />
        </Tabs.Content>

        <Tabs.Content value="moments" className="outline-none">
          <MomentsView
            demoMode={demoMode}
            currentState={effectiveEvaluation.state}
            moments={DEMO_MOMENTS}
            chats={DEMO_CHATS}
            selectedChatIds={selectedChatIds}
            selectedMomentIds={selectedMomentIds}
            onToggleSelectMoment={handleToggleSelectMoment}
            onToggleSelectChat={handleToggleSelectChat}
            onOpenLightbox={handleOpenLightbox}
            onNavigate={setActiveTab}
            onEnableDemoMode={() => handleToggleDemoMode(true)}
          />
        </Tabs.Content>

        <Tabs.Content value="export" className="outline-none">
          <ExportView
            demoMode={demoMode}
            currentState={effectiveEvaluation.state}
            chats={DEMO_CHATS}
            moments={DEMO_MOMENTS}
            selectedChatIds={selectedChatIds}
            selectedMomentIds={selectedMomentIds}
            onRunningChange={setExportRunning}
            onNavigate={setActiveTab}
            onEnableDemoMode={() => handleToggleDemoMode(true)}
          />
        </Tabs.Content>
      </main>

      <ImageLightbox
        items={lightboxItems}
        activeIndex={lightboxIndex}
        onClose={handleCloseLightbox}
        onChangeIndex={setLightboxIndex}
      />
    </Tabs.Root>
  );
}

export default App;
