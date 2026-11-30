//! 线索 AI 私域助手四态运行契约与结构化 IPC 错误模型。
//!
//! 覆盖产品规格定义的 4 种真实运行状态：
//! 1. [`RuntimeReadinessState::EnvUnready`]（`env_unready`）
//! 2. [`RuntimeReadinessState::VersionGated`]（`version_gated`）
//! 3. [`RuntimeReadinessState::KeyMissingOrInvalid`]（`key_missing_or_invalid`）
//! 4. [`RuntimeReadinessState::Ready`]（`ready`）

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// 顶层四态运行契约。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeReadinessState {
    /// 未检测到本地微信数据目录，或 macOS 未授予「完全磁盘访问权限」。
    EnvUnready,
    /// Windows 微信版本命中红灯拦截（3.x 或高风控）或黄灯待用户显式确认。
    VersionGated,
    /// 尚未配置 64 位数据库密钥、格式无效或与本地库不匹配。
    KeyMissingOrInvalid,
    /// 本地只读连接已就绪，可离线浏览与筛选导出。
    Ready,
}

impl RuntimeReadinessState {
    /// 返回与前后端契约一致的稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnvUnready => "env_unready",
            Self::VersionGated => "version_gated",
            Self::KeyMissingOrInvalid => "key_missing_or_invalid",
            Self::Ready => "ready",
        }
    }
}

/// Windows 微信版本安全分级（红 / 黄 / 绿）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionGateLevel {
    /// 实机验证通过的 4.x 安全版本区间。
    Green,
    /// 未实测过的 4.x 版本，需用户显式勾选风险确认。
    Yellow,
    /// 3.x 老版本、非法格式或已知高风控版本，直接拦截。
    Red,
}

/// 闭区间版本范围（含起止版本号）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionRange {
    /// 区间起点（含）。
    pub min: (u32, u32, u32, u32),
    /// 区间终点（含）。
    pub max: (u32, u32, u32, u32),
}

impl VersionRange {
    /// 判断版本元组 `v` 是否落在本闭区间内。
    #[must_use]
    pub const fn contains(self, v: (u32, u32, u32, u32)) -> bool {
        let ge_min = v.0 > self.min.0
            || (v.0 == self.min.0
                && (v.1 > self.min.1
                    || (v.1 == self.min.1
                        && (v.2 > self.min.2 || (v.2 == self.min.2 && v.3 >= self.min.3)))));
        let le_max = v.0 < self.max.0
            || (v.0 == self.max.0
                && (v.1 < self.max.1
                    || (v.1 == self.max.1
                        && (v.2 < self.max.2 || (v.2 == self.max.2 && v.3 <= self.max.3)))));
        ge_min && le_max
    }
}

/// Windows 微信红/黄/绿版本安全策略表。
///
/// 在独立干净 Windows 测试机完成真微信实测后，只需把实测通过的 4.x 版本区间回填到
/// `green_ranges`，或把确认高风控的版本登记到 `known_high_risk_ranges` 即可生效。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionGatePolicy {
    /// 经实机验证通过的 4.x 绿灯版本区间。
    pub green_ranges: &'static [VersionRange],
    /// 已知高风控或不兼容的 4.x 红灯拦截区间。
    pub known_high_risk_ranges: &'static [VersionRange],
    /// 面向用户的绿灯区间简要说明。
    pub green_policy_summary: &'static str,
}

/// 当前内置的 Windows 微信版本安全策略表。
///
/// - 绿灯：`4.0.0.0` ~ `4.0.x.y`（已验证基线区间）；
/// - 黄灯：其余未实测的 `4.1.x+` 新版本（特别是 `4.1.4+` 需在干净测试机实测后回填绿灯清单）；
/// - 红灯：微信 `3.x` 老版本、未知主版本或登记的高风控版本。
pub const DEFAULT_WINDOWS_VERSION_POLICY: VersionGatePolicy = VersionGatePolicy {
    green_ranges: &[VersionRange {
        min: (4, 0, 0, 0),
        max: (4, 0, u32::MAX, u32::MAX),
    }],
    known_high_risk_ranges: &[],
    green_policy_summary: "已验证绿灯区间：4.0.x（4.1.x+ 新版本将触发黄灯确认，待真机实测回填绿灯清单）",
};

/// Windows 微信红/黄/绿版本安全检定的结构化结论。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionGateDecision {
    /// 红 / 黄 / 绿安全级别。
    pub level: VersionGateLevel,
    /// 检测到的原始版本号（若未检测到则为 `null`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected_version: Option<String>,
    /// 面向用户的清晰人话判定说明。
    pub reason: String,
    /// 当前策略的绿灯区间说明。
    pub green_policy_summary: String,
    /// 是否需要用户显式确认风险后才能继续一次取钥（仅黄灯为 `true`）。
    pub requires_confirmation: bool,
    /// 在通过确认（若需）后是否允许执行一次取钥（红灯恒为 `false`）。
    pub allows_key_capture: bool,
}

/// 单项健康体检条目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticCheck {
    /// 体检项唯一键。
    pub id: String,
    /// 面向用户的简短标签。
    pub label: String,
    /// 是否通过。
    pub passed: bool,
    /// 脱敏后的诊断说明（绝不包含本地用户名路径或密钥原文）。
    pub detail: String,
}

/// 四态判定输入参数（供 Tauri IPC 命令与单元测试共用）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeCheckInput {
    /// 目标平台标识（`"windows"` 或 `"macos"`；为空时取当前运行平台）。
    #[serde(default)]
    pub platform: Option<String>,
    /// 本地微信数据目录是否可检测到。
    pub data_dir_exists: bool,
    /// macOS 是否已授予「完全磁盘访问权限」（Windows 端忽略）。
    #[serde(default = "default_true")]
    pub full_disk_access_granted: bool,
    /// 检测到的微信版本号（如 `"4.0.3.22"`）。
    #[serde(default)]
    pub wechat_version: Option<String>,
    /// 用户是否已显式勾选确认黄灯版本风险。
    #[serde(default)]
    pub yellow_risk_acknowledged: bool,
    /// 可选的 64 位十六进制数据库密钥（仅做格式校验，绝不回显或写日志）。
    #[serde(default)]
    pub db_key_hex: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// 顶层四态评估结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeEvaluation {
    /// 当前归一化运行平台。
    pub platform: String,
    /// 判定后的顶层四态。
    pub state: RuntimeReadinessState,
    /// 版本门禁级别（Windows 端有值，非 Windows 端为 `null`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_level: Option<VersionGateLevel>,
    /// 是否始终以纯只读零写入模式运行。
    pub read_only_mode: bool,
    /// 面向用户的状态摘要。
    pub summary: String,
    /// 建议用户采取的下一步动作。
    pub next_action: String,
    /// 细项体检记录。
    pub checks: Vec<DiagnosticCheck>,
}

/// Tauri 桌面端健康自检返回契约。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthCheckResponse {
    /// 应用名称。
    pub app_name: String,
    /// 应用版本号。
    pub app_version: String,
    /// 当前操作系统。
    pub platform: String,
    /// 当前 CPU 架构。
    pub arch: String,
    /// 是否纯只读本地模式（恒为 `true`）。
    pub read_only_mode: bool,
    /// 当前检测得到的顶层运行状态。
    pub state: RuntimeReadinessState,
    /// 状态摘要。
    pub summary: String,
    /// 建议的下一步动作。
    pub next_action: String,
    /// 分项体检结果。
    pub checks: Vec<DiagnosticCheck>,
}

/// 校验只读会话就绪后返回的安全摘要（绝不回显密钥原文）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionReadySummary {
    /// 当前状态，成功路径恒为 `ready`。
    pub state: RuntimeReadinessState,
    /// 规范化平台名。
    pub platform: String,
    /// 是否只读离线模式。
    pub read_only_mode: bool,
    /// 密钥长度校验结果（恒为 64 字符）。
    pub key_hex_length: usize,
    /// 状态说明。
    pub summary: String,
}

/// 结构化 IPC 错误，供 Tauri 命令在未就绪、门禁拦截或参数无效时统一返回。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandError {
    /// 稳定机器可读错误码。
    pub code: String,
    /// 对应的四态归属。
    pub state: RuntimeReadinessState,
    /// 面向用户的清晰错误说明。
    pub message: String,
    /// 是否可通过用户引导修复。
    pub recoverable: bool,
    /// 明确的下一步操作建议。
    pub next_action: String,
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] ({}) {}", self.code, self.state.as_str(), self.message)
    }
}

impl std::error::Error for CommandError {}

/// 解析 `major.minor[.patch[.build]]` 版本号。
#[must_use]
pub fn parse_version_tuple(version: &str) -> Option<(u32, u32, u32, u32)> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() < 2 || parts.len() > 4 {
        return None;
    }
    let mut nums = [0u32; 4];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums[idx] = part.parse::<u32>().ok()?;
    }
    Some((nums[0], nums[1], nums[2], nums[3]))
}

/// 按指定策略表判定 Windows 微信版本的红 / 黄 / 绿安全级别。
#[must_use]
pub fn classify_windows_wechat_version_with_policy(
    version: &str,
    policy: &VersionGatePolicy,
) -> VersionGateLevel {
    let Some(tuple) = parse_version_tuple(version) else {
        return VersionGateLevel::Red;
    };
    if tuple.0 != 4 {
        return VersionGateLevel::Red;
    }
    if policy.known_high_risk_ranges.iter().any(|r| r.contains(tuple)) {
        return VersionGateLevel::Red;
    }
    if policy.green_ranges.iter().any(|r| r.contains(tuple)) {
        VersionGateLevel::Green
    } else {
        VersionGateLevel::Yellow
    }
}

/// 判定 Windows 微信版本的红 / 黄 / 绿安全级别（使用 [`DEFAULT_WINDOWS_VERSION_POLICY`]）。
///
/// - 命中 `green_ranges` 的 `4.x` 版本 → `Green`
/// - 命中 `known_high_risk_ranges`、`3.*`、非法版本或其他主版本号 → `Red`（直接拦截）
/// - 其他 `4.*` 未实测新版本 → `Yellow`（需用户显式勾选风险确认）
#[must_use]
pub fn classify_windows_wechat_version(version: &str) -> VersionGateLevel {
    classify_windows_wechat_version_with_policy(version, &DEFAULT_WINDOWS_VERSION_POLICY)
}

/// 生成带人话原因与确认要求的 Windows 微信红/黄/绿安全门禁判定结果（纯内存/纯磁盘版本号计算，绝不碰进程）。
#[must_use]
pub fn evaluate_windows_version_gate_with_policy(
    version: Option<&str>,
    policy: &VersionGatePolicy,
) -> VersionGateDecision {
    let cleaned = version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let Some(ver_str) = cleaned else {
        return VersionGateDecision {
            level: VersionGateLevel::Red,
            detected_version: None,
            reason: "未能从磁盘读取到有效微信版本号，已触发红灯拦截以保护账号安全。".into(),
            green_policy_summary: policy.green_policy_summary.into(),
            requires_confirmation: false,
            allows_key_capture: false,
        };
    };

    let Some(tuple) = parse_version_tuple(&ver_str) else {
        return VersionGateDecision {
            level: VersionGateLevel::Red,
            detected_version: Some(ver_str),
            reason: "读取到的微信版本号格式异常，已触发红灯拦截并停止后续取钥。".into(),
            green_policy_summary: policy.green_policy_summary.into(),
            requires_confirmation: false,
            allows_key_capture: false,
        };
    };

    if tuple.0 < 4 {
        return VersionGateDecision {
            level: VersionGateLevel::Red,
            detected_version: Some(ver_str),
            reason: "检测到微信 3.x 或更早老版本（红灯拦截），本助手仅支持微信 4.x 只读结构，请升级后再使用。".into(),
            green_policy_summary: policy.green_policy_summary.into(),
            requires_confirmation: false,
            allows_key_capture: false,
        };
    }

    if tuple.0 > 4 {
        return VersionGateDecision {
            level: VersionGateLevel::Red,
            detected_version: Some(ver_str),
            reason: "检测到不受支持的微信大版本（红灯拦截），已拒绝接触微信进程以避免风控风险。".into(),
            green_policy_summary: policy.green_policy_summary.into(),
            requires_confirmation: false,
            allows_key_capture: false,
        };
    }

    if policy.known_high_risk_ranges.iter().any(|r| r.contains(tuple)) {
        return VersionGateDecision {
            level: VersionGateLevel::Red,
            detected_version: Some(ver_str),
            reason: "当前微信 4.x 版本命中已知高风控拦截清单（红灯拦截），已禁止执行一次取钥。".into(),
            green_policy_summary: policy.green_policy_summary.into(),
            requires_confirmation: false,
            allows_key_capture: false,
        };
    }

    if policy.green_ranges.iter().any(|r| r.contains(tuple)) {
        return VersionGateDecision {
            level: VersionGateLevel::Green,
            detected_version: Some(ver_str),
            reason: "当前微信 4.x 版本位于已实机验证的绿灯安全区间内，可执行一次取钥并离线只读。".into(),
            green_policy_summary: policy.green_policy_summary.into(),
            requires_confirmation: false,
            allows_key_capture: true,
        };
    }

    VersionGateDecision {
        level: VersionGateLevel::Yellow,
        detected_version: Some(ver_str),
        reason: "当前微信 4.x 版本尚未进入实机验证绿灯清单（黄灯提醒），需你显式确认风险后才能执行一次取钥；若取消将立即安全退出，不接触微信进程。".into(),
        green_policy_summary: policy.green_policy_summary.into(),
        requires_confirmation: true,
        allows_key_capture: true,
    }
}

/// 使用默认策略评估 Windows 微信版本安全门禁。
#[must_use]
pub fn evaluate_windows_version_gate(version: Option<&str>) -> VersionGateDecision {
    evaluate_windows_version_gate_with_policy(version, &DEFAULT_WINDOWS_VERSION_POLICY)
}

/// 校验 64 位十六进制 SQLCipher 数据库密钥格式（仅检查格式，绝不输出内容）。
#[must_use]
pub fn is_valid_db_key_hex(candidate: &str) -> bool {
    let trimmed = candidate.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 归一化平台名称。
#[must_use]
pub fn normalize_platform(platform: Option<&str>) -> String {
    match platform.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => raw.to_ascii_lowercase(),
        None => std::env::consts::OS.to_string(),
    }
}

/// 根据输入环境与凭据状态，确定性地评估顶层 4 态契约。
#[must_use]
pub fn evaluate_runtime_state(input: &RuntimeCheckInput) -> RuntimeEvaluation {
    let platform = normalize_platform(input.platform.as_deref());
    let mut checks = Vec::new();

    checks.push(DiagnosticCheck {
        id: "data_dir".into(),
        label: "本地微信数据目录".into(),
        passed: input.data_dir_exists,
        detail: if input.data_dir_exists {
            "已检测到本地微信数据目录结构（纯只读探测）".into()
        } else {
            "未检测到本地微信数据目录".into()
        },
    });

    if platform == "macos" {
        checks.push(DiagnosticCheck {
            id: "full_disk_access".into(),
            label: "完全磁盘访问权限".into(),
            passed: input.full_disk_access_granted,
            detail: if input.full_disk_access_granted {
                "已具备只读访问权限".into()
            } else {
                "尚未授予「完全磁盘访问权限」，请按引导开启".into()
            },
        });
    }

    // 1. 环境未就绪 / 无权限态
    if !input.data_dir_exists {
        return RuntimeEvaluation {
            platform,
            state: RuntimeReadinessState::EnvUnready,
            version_level: None,
            read_only_mode: true,
            summary: "未检测到本地微信数据目录，请先确认本机已安装并登录过微信 4.x。".into(),
            next_action: "确认本机微信数据目录存在后重新检测，或使用脱敏样例包体验。".into(),
            checks,
        };
    }

    if platform == "macos" && !input.full_disk_access_granted {
        return RuntimeEvaluation {
            platform,
            state: RuntimeReadinessState::EnvUnready,
            version_level: None,
            read_only_mode: true,
            summary: "macOS 尚未授予「完全磁盘访问权限」，无法只读探测微信数据目录。".into(),
            next_action: "前往系统设置开启完全磁盘访问权限后自动复检。".into(),
            checks,
        };
    }

    // 2. Windows 微信版本安全拦截 / 风险待确认态
    let mut version_level = None;
    if platform == "windows" {
        let level = input
            .wechat_version
            .as_deref()
            .map(classify_windows_wechat_version)
            .unwrap_or(VersionGateLevel::Red);
        version_level = Some(level);
        match level {
            VersionGateLevel::Red => {
                checks.push(DiagnosticCheck {
                    id: "version_gate".into(),
                    label: "微信版本安全门禁".into(),
                    passed: false,
                    detail: "命中红灯拦截（3.x 老版本、版本缺失或不受支持版本）".into(),
                });
                return RuntimeEvaluation {
                    platform,
                    state: RuntimeReadinessState::VersionGated,
                    version_level,
                    read_only_mode: true,
                    summary: "当前 Windows 微信版本未通过安全门禁（红灯拦截），已停止后续取钥操作。".into(),
                    next_action: "请升级至受支持的微信 4.x 桌面版后再重新检测。".into(),
                    checks,
                };
            }
            VersionGateLevel::Yellow if !input.yellow_risk_acknowledged => {
                checks.push(DiagnosticCheck {
                    id: "version_gate".into(),
                    label: "微信版本安全门禁".into(),
                    passed: false,
                    detail: "命中黄灯提醒（未实测 4.x 新版本，等待用户显式确认）".into(),
                });
                return RuntimeEvaluation {
                    platform,
                    state: RuntimeReadinessState::VersionGated,
                    version_level,
                    read_only_mode: true,
                    summary: "检测到未实测的微信 4.x 新版本（黄灯），需人工确认风险后方可继续。".into(),
                    next_action: "阅读风险提示并显式勾选确认后重试，或使用已导入的本地密钥离线打开。".into(),
                    checks,
                };
            }
            VersionGateLevel::Green | VersionGateLevel::Yellow => {
                checks.push(DiagnosticCheck {
                    id: "version_gate".into(),
                    label: "微信版本安全门禁".into(),
                    passed: true,
                    detail: if level == VersionGateLevel::Green {
                        "版本位于已验证绿灯区间".into()
                    } else {
                        "黄灯版本已由用户显式确认".into()
                    },
                });
            }
        }
    }

    // 3. 缺密钥 / 密钥失效态
    match input.db_key_hex.as_deref().map(str::trim) {
        None | Some("") => {
            checks.push(DiagnosticCheck {
                id: "db_key".into(),
                label: "数据库只读密钥".into(),
                passed: false,
                detail: "尚未配置本机数据库密钥".into(),
            });
            RuntimeEvaluation {
                platform,
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                version_level,
                read_only_mode: true,
                summary: "环境检查已通过，但尚未获取到可用的 64 位数据库只读密钥。".into(),
                next_action: "请在后续向导中完成一次取钥或导入本地密钥文件。".into(),
                checks,
            }
        }
        Some(key) if !is_valid_db_key_hex(key) => {
            checks.push(DiagnosticCheck {
                id: "db_key".into(),
                label: "数据库只读密钥".into(),
                passed: false,
                detail: "密钥格式无效（必须为 64 位十六进制字符串）".into(),
            });
            RuntimeEvaluation {
                platform,
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                version_level,
                read_only_mode: true,
                summary: "提供的数据库密钥格式不合法，已拒绝加载以避免读取异常。".into(),
                next_action: "请检查密钥是否为完整的 64 位十六进制字符串后重新输入或导入。".into(),
                checks,
            }
        }
        Some(_) => {
            checks.push(DiagnosticCheck {
                id: "db_key".into(),
                label: "数据库只读密钥".into(),
                passed: true,
                detail: "已提供符合 64 位十六进制格式校验的密钥".into(),
            });
            // 4. 只读连接就绪态
            RuntimeEvaluation {
                platform,
                state: RuntimeReadinessState::Ready,
                version_level,
                read_only_mode: true,
                summary: "只读离线连接前置条件全部就绪，可安全浏览与筛选导出。".into(),
                next_action: "进入聊天记录、朋友圈或导出任务面板开始离线整理。".into(),
                checks,
            }
        }
    }
}

/// 校验发起只读会话请求：仅在 `ready` 态返回 `Ok`，否则返回结构化 [`CommandError`]。
///
/// # Errors
///
/// 当平台参数非法或环境处于 `env_unready` / `version_gated` / `key_missing_or_invalid` 任一拦截态时返回结构化错误。
pub fn validate_session_request(input: &RuntimeCheckInput) -> Result<SessionReadySummary, CommandError> {
    let platform = normalize_platform(input.platform.as_deref());
    if !matches!(platform.as_str(), "windows" | "macos") {
        return Err(CommandError {
            code: "INVALID_ARGUMENTS".into(),
            state: RuntimeReadinessState::EnvUnready,
            message: format!("不支持的目标平台参数：{platform}"),
            recoverable: true,
            next_action: "请传入受支持的平台标识（windows 或 macos）或留空自动检测。".into(),
        });
    }

    let eval = evaluate_runtime_state(input);
    match eval.state {
        RuntimeReadinessState::Ready => Ok(SessionReadySummary {
            state: RuntimeReadinessState::Ready,
            platform: eval.platform,
            read_only_mode: true,
            key_hex_length: 64,
            summary: eval.summary,
        }),
        RuntimeReadinessState::EnvUnready => Err(CommandError {
            code: if eval.platform == "macos" && input.data_dir_exists && !input.full_disk_access_granted {
                "FULL_DISK_ACCESS_REQUIRED".into()
            } else {
                "ENV_UNREADY".into()
            },
            state: RuntimeReadinessState::EnvUnready,
            message: eval.summary,
            recoverable: true,
            next_action: eval.next_action,
        }),
        RuntimeReadinessState::VersionGated => Err(CommandError {
            code: match eval.version_level {
                Some(VersionGateLevel::Yellow) => "VERSION_CONFIRMATION_REQUIRED".into(),
                _ => "VERSION_BLOCKED".into(),
            },
            state: RuntimeReadinessState::VersionGated,
            message: eval.summary,
            recoverable: true,
            next_action: eval.next_action,
        }),
        RuntimeReadinessState::KeyMissingOrInvalid => {
            let has_non_empty = input
                .db_key_hex
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            Err(CommandError {
                code: if has_non_empty {
                    "KEY_INVALID_FORMAT".into()
                } else {
                    "KEY_MISSING".into()
                },
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                message: eval.summary,
                recoverable: true,
                next_action: eval.next_action,
            })
        }
    }
}

/// 探测本机默认微信 4.x 数据目录是否存在（纯只读元数据判断，绝不读取内容，也不泄露用户目录路径）。
#[must_use]
pub fn detect_default_wechat_data_dir_present() -> bool {
    default_wechat_data_dir_candidates()
        .into_iter()
        .any(|path| path.is_dir())
}

fn default_wechat_data_dir_candidates() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if cfg!(windows) {
        if let Some(docs) = dirs::document_dir() {
            dirs.push(docs.join("xwechat_files"));
        }
    } else if cfg!(target_os = "macos") {
        if let Some(home) = dirs::home_dir() {
            dirs.push(
                home.join("Library")
                    .join("Containers")
                    .join("com.tencent.xinWeChat")
                    .join("Data")
                    .join("Documents")
                    .join("xwechat_files"),
            );
        }
    }
    dirs
}

/// 执行宿主真实环境健康自检（不接受任何测试绕过开关；Windows 端纯磁盘探测微信目录与版本，绝不接触进程）。
#[must_use]
pub fn default_host_health_check(app_version: &str) -> HealthCheckResponse {
    let (data_dir_exists, wechat_version) = if cfg!(windows) {
        let data_present = xpa_native::win_wechat::discover_windows_data_root(None).is_some()
            || detect_default_wechat_data_dir_present();
        let install = xpa_native::win_wechat::discover_windows_wechat_install(None);
        // 仅当数据目录与微信程序都就绪时再推进版本门禁；缺失程序时归入 env_unready。
        if !data_present || !install.installed {
            (false, install.version)
        } else {
            (true, install.version)
        }
    } else {
        (detect_default_wechat_data_dir_present(), None)
    };
    let eval = evaluate_runtime_state(&RuntimeCheckInput {
        platform: None,
        data_dir_exists,
        full_disk_access_granted: true,
        wechat_version,
        yellow_risk_acknowledged: false,
        db_key_hex: None,
    });

    HealthCheckResponse {
        app_name: "线索 AI 私域助手".into(),
        app_version: app_version.to_string(),
        platform: eval.platform,
        arch: std::env::consts::ARCH.to_string(),
        read_only_mode: true,
        state: eval.state,
        summary: eval.summary,
        next_action: eval.next_action,
        checks: eval.checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYNTHETIC_KEY_64: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn covers_env_unready_for_missing_dir_and_macos_fda() {
        let missing_dir = RuntimeCheckInput {
            platform: Some("windows".into()),
            data_dir_exists: false,
            full_disk_access_granted: true,
            wechat_version: Some("4.0.3.22".into()),
            yellow_risk_acknowledged: false,
            db_key_hex: Some(SYNTHETIC_KEY_64.into()),
        };
        let eval = evaluate_runtime_state(&missing_dir);
        assert_eq!(eval.state, RuntimeReadinessState::EnvUnready);
        let err = validate_session_request(&missing_dir).unwrap_err();
        assert_eq!(err.code, "ENV_UNREADY");
        assert_eq!(err.state, RuntimeReadinessState::EnvUnready);

        let mac_no_fda = RuntimeCheckInput {
            platform: Some("macos".into()),
            data_dir_exists: true,
            full_disk_access_granted: false,
            wechat_version: None,
            yellow_risk_acknowledged: false,
            db_key_hex: Some(SYNTHETIC_KEY_64.into()),
        };
        let mac_eval = evaluate_runtime_state(&mac_no_fda);
        assert_eq!(mac_eval.state, RuntimeReadinessState::EnvUnready);
        let mac_err = validate_session_request(&mac_no_fda).unwrap_err();
        assert_eq!(mac_err.code, "FULL_DISK_ACCESS_REQUIRED");
    }

    #[test]
    fn covers_version_gated_red_and_yellow_transitions() {
        let red_3x = RuntimeCheckInput {
            platform: Some("windows".into()),
            data_dir_exists: true,
            full_disk_access_granted: true,
            wechat_version: Some("3.9.12.15".into()),
            yellow_risk_acknowledged: true,
            db_key_hex: Some(SYNTHETIC_KEY_64.into()),
        };
        let eval_red = evaluate_runtime_state(&red_3x);
        assert_eq!(eval_red.state, RuntimeReadinessState::VersionGated);
        assert_eq!(eval_red.version_level, Some(VersionGateLevel::Red));
        assert_eq!(
            validate_session_request(&red_3x).unwrap_err().code,
            "VERSION_BLOCKED"
        );

        let yellow_unacked = RuntimeCheckInput {
            platform: Some("windows".into()),
            data_dir_exists: true,
            full_disk_access_granted: true,
            wechat_version: Some("4.2.0.1".into()),
            yellow_risk_acknowledged: false,
            db_key_hex: Some(SYNTHETIC_KEY_64.into()),
        };
        let eval_yellow = evaluate_runtime_state(&yellow_unacked);
        assert_eq!(eval_yellow.state, RuntimeReadinessState::VersionGated);
        assert_eq!(eval_yellow.version_level, Some(VersionGateLevel::Yellow));
        assert_eq!(
            validate_session_request(&yellow_unacked).unwrap_err().code,
            "VERSION_CONFIRMATION_REQUIRED"
        );

        let mut yellow_acked = yellow_unacked;
        yellow_acked.yellow_risk_acknowledged = true;
        assert_eq!(
            evaluate_runtime_state(&yellow_acked).state,
            RuntimeReadinessState::Ready
        );
    }

    #[test]
    fn covers_key_missing_or_invalid_without_echoing_secret() {
        let missing = RuntimeCheckInput {
            platform: Some("windows".into()),
            data_dir_exists: true,
            full_disk_access_granted: true,
            wechat_version: Some("4.0.3.22".into()),
            yellow_risk_acknowledged: false,
            db_key_hex: None,
        };
        assert_eq!(
            evaluate_runtime_state(&missing).state,
            RuntimeReadinessState::KeyMissingOrInvalid
        );
        assert_eq!(
            validate_session_request(&missing).unwrap_err().code,
            "KEY_MISSING"
        );

        let invalid = RuntimeCheckInput {
            db_key_hex: Some("not-a-valid-key-zzzz".into()),
            ..missing
        };
        let err = validate_session_request(&invalid).unwrap_err();
        assert_eq!(err.state, RuntimeReadinessState::KeyMissingOrInvalid);
        assert_eq!(err.code, "KEY_INVALID_FORMAT");
        assert!(!err.message.contains("not-a-valid-key-zzzz"));
    }

    #[test]
    fn covers_ready_state_and_rejects_invalid_platform_arguments() {
        let ready = RuntimeCheckInput {
            platform: Some("windows".into()),
            data_dir_exists: true,
            full_disk_access_granted: true,
            wechat_version: Some("4.0.3.22".into()),
            yellow_risk_acknowledged: false,
            db_key_hex: Some(SYNTHETIC_KEY_64.into()),
        };
        let ok = validate_session_request(&ready).unwrap();
        assert_eq!(ok.state, RuntimeReadinessState::Ready);
        assert!(ok.read_only_mode);
        assert_eq!(ok.key_hex_length, 64);

        let bad_platform = RuntimeCheckInput {
            platform: Some("plan9".into()),
            ..ready.clone()
        };
        let err = validate_session_request(&bad_platform).unwrap_err();
        assert_eq!(err.code, "INVALID_ARGUMENTS");

        let linux_platform = RuntimeCheckInput {
            platform: Some("linux".into()),
            ..ready
        };
        let err_linux = validate_session_request(&linux_platform).unwrap_err();
        assert_eq!(err_linux.code, "INVALID_ARGUMENTS");
    }
}
