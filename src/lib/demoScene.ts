import type {
  DiagnosticCheck,
  RuntimeCheckInput,
  RuntimeEvaluation,
  RuntimeReadinessState,
  VersionGateLevel,
} from "./ipc";
import type { NavSection, PlatformTarget } from "../types/assistant";

export interface InitialUiPreset {
  demoMode: boolean;
  activeTab: NavSection;
  darkMode: boolean;
  platform: PlatformTarget;
  demoState: RuntimeReadinessState;
  versionSubMode: "red" | "yellow";
}

export const DEMO_VALID_KEY_HEX =
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/**
 * 依据浏览器 / WebView 宿主标识推断初始系统平台（真实运行态下随后由 Rust `health_check().platform` 覆盖为权威值）。
 */
export function detectBrowserHostPlatform(): PlatformTarget {
  if (typeof navigator === "undefined") {
    return "windows";
  }
  const ua = `${navigator.platform ?? ""} ${navigator.userAgent ?? ""}`;
  return /mac/i.test(ua) ? "macos" : "windows";
}

/**
 * 解析可选的演示视图查询参数（仅用于双端零依赖预览与脱敏截图场景，绝不绕过任何后端校验门禁）。
 */
export function parseInitialUiPreset(
  search: string,
  defaultPlatform: PlatformTarget = "windows"
): InitialUiPreset {
  const params = new URLSearchParams(search);
  const scene = params.get("scene");
  const themeParam = params.get("theme");
  const demoParam = params.get("demo");

  const preset: InitialUiPreset = {
    demoMode: demoParam === "1" || demoParam === "true",
    activeTab: "overview",
    darkMode: themeParam === "dark",
    platform: defaultPlatform,
    demoState: "ready",
    versionSubMode: "yellow",
  };

  switch (scene) {
    case "win-overview":
      preset.demoMode = true;
      preset.activeTab = "overview";
      preset.platform = "windows";
      preset.demoState = "ready";
      break;
    case "win-version-gate":
      preset.demoMode = true;
      preset.activeTab = "overview";
      preset.platform = "windows";
      preset.demoState = "version_gated";
      preset.versionSubMode = "yellow";
      break;
    case "mac-fda":
      preset.demoMode = true;
      preset.activeTab = "overview";
      preset.platform = "macos";
      preset.demoState = "env_unready";
      break;
    case "key-guide":
      preset.demoMode = true;
      preset.activeTab = "overview";
      preset.platform = "windows";
      preset.demoState = "key_missing_or_invalid";
      break;
    case "moments-grid":
      preset.demoMode = true;
      preset.activeTab = "moments";
      preset.platform = "windows";
      preset.demoState = "ready";
      break;
    case "chats-preview":
      preset.demoMode = true;
      preset.activeTab = "chats";
      preset.platform = "windows";
      preset.demoState = "ready";
      break;
    case "export-dark":
      preset.demoMode = true;
      preset.activeTab = "export";
      preset.platform = "windows";
      preset.demoState = "ready";
      preset.darkMode = themeParam !== "light";
      break;
    default:
      break;
  }

  if (themeParam === "dark") {
    preset.darkMode = true;
  } else if (themeParam === "light") {
    preset.darkMode = false;
  }

  return preset;
}

export function isValidDbKeyHex(candidate: string): boolean {
  const trimmed = candidate.trim();
  return trimmed.length === 64 && /^[0-9a-fA-F]{64}$/.test(trimmed);
}

export function classifyWindowsWeChatVersion(version: string): VersionGateLevel {
  const trimmed = version.trim();
  if (!trimmed) return "red";
  const parts = trimmed.split(".");
  if (parts.length < 2 || parts.length > 4) return "red";
  if (!parts.every((p) => /^\d+$/.test(p))) return "red";
  const major = Number(parts[0]);
  const minor = Number(parts[1]);
  if (major !== 4) return "red";
  return minor === 0 ? "green" : "yellow";
}

/**
 * 与 `crates/xpa-core/src/state.rs` 完全同构的纯前端演示态判定函数（浏览器预览与单测零依赖运行）。
 */
export function evaluateLocalRuntimeState(input: RuntimeCheckInput): RuntimeEvaluation {
  const platform = (input.platform ?? "windows").trim().toLowerCase();
  const checks: DiagnosticCheck[] = [];

  checks.push({
    id: "read_only_mode",
    label: "100% 本地只读离线模式",
    passed: true,
    detail: "按页内存只读解密，不写回微信原文件，不上传任何私域内容",
  });

  if (platform === "macos" && input.fullDiskAccessGranted === false) {
    checks.push({
      id: "full_disk_access",
      label: "macOS 完全磁盘访问权限",
      passed: false,
      detail: "尚未授予「完全磁盘访问权限」，5 秒安全探测无法读取微信数据目录",
    });
    return {
      platform,
      state: "env_unready",
      readOnlyMode: true,
      summary: "macOS 尚未授予「完全磁盘访问权限」，请按 3 步向导完成授权。",
      nextAction: "打开系统设置 → 隐私与安全性 → 完全磁盘访问权限，勾选本应用后自动复检。",
      checks,
    };
  }

  if (platform === "macos") {
    checks.push({
      id: "full_disk_access",
      label: "macOS 完全磁盘访问权限",
      passed: true,
      detail: "已通过 5 秒防挂死探测，具备微信目录只读权限",
    });
  }

  if (!input.dataDirExists) {
    checks.push({
      id: "data_dir",
      label: "微信本地数据目录",
      passed: false,
      detail: "未检测到本机微信 4.x 本地数据目录",
    });
    return {
      platform,
      state: "env_unready",
      readOnlyMode: true,
      summary: "未检测到本机微信数据目录，请先登录微信桌面端或开启演示体验模式。",
      nextAction: "确认已安装并登录微信桌面端，或一键生成 10 分钟脱敏样例包体验。",
      checks,
    };
  }

  checks.push({
    id: "data_dir",
    label: "微信本地数据目录",
    passed: true,
    detail: "已检测到本地只读数据目录（脱敏展示）",
  });

  let versionLevel: VersionGateLevel | undefined;
  if (platform === "windows") {
    const ver = input.wechatVersion?.trim() ?? "";
    versionLevel = classifyWindowsWeChatVersion(ver);
    if (versionLevel === "red") {
      checks.push({
        id: "version_gate",
        label: "Windows 微信版本门禁",
        passed: false,
        detail: `命中红灯拦截（当前版本 ${ver || "未识别"} 不在 4.x 安全范围内）`,
      });
      return {
        platform,
        state: "version_gated",
        versionLevel,
        readOnlyMode: true,
        summary: "检测到微信 3.x 或高风控版本（红灯），已自动暂停敏感读取以保护账号安全。",
        nextAction: "请升级至已验证的微信 4.0.x 版本，或改用已保存的本地只读密钥离线打开。",
        checks,
      };
    }

    if (versionLevel === "yellow" && !input.yellowRiskAcknowledged) {
      checks.push({
        id: "version_gate",
        label: "Windows 微信版本门禁",
        passed: false,
        detail: `命中黄灯提醒（微信 ${ver} 为未实测新版本，需显式勾选确认）`,
      });
      return {
        platform,
        state: "version_gated",
        versionLevel,
        readOnlyMode: true,
        summary: "检测到未实测的微信 4.x 新版本（黄灯），请阅读风险提示并显式勾选确认后继续。",
        nextAction: "勾选风险知情确认框后点击继续，或使用已导入的本地密钥离线浏览。",
        checks,
      };
    }

    checks.push({
      id: "version_gate",
      label: "Windows 微信版本门禁",
      passed: true,
      detail:
        versionLevel === "green"
          ? `微信 ${ver} 位于已实测绿灯安全区间`
          : `微信 ${ver} 黄灯风险已由用户显式确认`,
    });
  }

  const keyTrimmed = input.dbKeyHex?.trim() ?? "";
  if (!keyTrimmed) {
    checks.push({
      id: "db_key",
      label: "数据库只读密钥",
      passed: false,
      detail: "尚未获取或导入 64 位本地只读数据库密钥",
    });
    return {
      platform,
      state: "key_missing_or_invalid",
      versionLevel,
      readOnlyMode: true,
      summary: "环境与权限检查已通过，但尚未配置可用的 64 位只读数据库密钥。",
      nextAction: "完成一次取钥或导入本地密钥文件（仅存本机系统凭据库，零上传）。",
      checks,
    };
  }

  if (!isValidDbKeyHex(keyTrimmed)) {
    checks.push({
      id: "db_key",
      label: "数据库只读密钥",
      passed: false,
      detail: "密钥格式无效（需为 64 位十六进制字符，已拒绝加载且不回显内容）",
    });
    return {
      platform,
      state: "key_missing_or_invalid",
      versionLevel,
      readOnlyMode: true,
      summary: "提供的只读密钥格式不合法，已拦截加载以防解析异常。",
      nextAction: "请核对 64 位十六进制密钥或重新导入本地 wechat-keys.json。",
      checks,
    };
  }

  checks.push({
    id: "db_key",
    label: "数据库只读密钥",
    passed: true,
    detail: "已通过 64 位十六进制格式校验（加密缓存在本机凭据库）",
  });

  return {
    platform,
    state: "ready",
    versionLevel,
    readOnlyMode: true,
    summary: "本机只读连接已全部就绪，即使关闭微信也能离线浏览与导出 WorkBuddy 资产包。",
    nextAction: "前往聊天记录、朋友圈或导出任务，开始整理个人私域知识库。",
    checks,
  };
}
