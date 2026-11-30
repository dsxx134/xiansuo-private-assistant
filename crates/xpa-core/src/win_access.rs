//! Windows 微信 4.x 安全版本门禁、一次取钥本机凭据持久化、离线只读访问与纯硬盘图片密钥推导服务层。
//!
//! 严格遵守 `docs/architecture.md` §4.1 的四道防风控护栏：
//! 1. **纯磁盘红/黄/绿版本门禁**：接触进程前先纯读磁盘 PE 版本号，红灯强拦，黄灯须显式确认，取消即安全退出；
//! 2. **零常驻进程注入**：不向微信写入内存、不注入远程线程或常驻代码；
//! 3. **一次取钥 + Windows Credential Manager 加密持久化**：后续所有读取完全走按页只读 `cipher_vfs`，关掉微信亦可 100% 离线工作；
//! 4. **纯硬盘图片密钥推导**：仅扫描 `kvcomm` 文件名与 `_t.dat` 样本，零进程接触，绝不写回或修改微信原文件。

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xpa_native::credential_store::{zeroize_bytes, CredentialBackend};
use xpa_native::wcdb::Wcdb;
use xpa_native::win_wechat::{
    discover_windows_data_root, discover_windows_wechat_install, find_running_weixin_pids,
    VersionDetectionSource, WindowsWeChatInstall,
};
use xpa_native::wxkey::{interrupt_capture_and_wait, DbKeyError, WxKey};

use crate::chat_msg::map_msg_rows;
use crate::contract::SnsPost;
use crate::decrypt::{decrypt_file, parse_aes_key};
use crate::image::{mime_from_extension, unwrap_wxgf, ImageFormat};
use crate::image_keys::{acquire_image_keys, default_kvcomm_dirs, DEFAULT_SCAN_BUDGET};
use crate::keys::clean_account_dir_name;
use crate::sns::{enrich_post, CachedContact};
use crate::state::{
    evaluate_windows_version_gate, is_valid_db_key_hex, CommandError, DiagnosticCheck,
    RuntimeReadinessState, VersionGateDecision, VersionGateLevel,
};

/// 凭据库目标名前缀（按账号目录指纹隔离，不暴露个人路径与真实微信号）。
const CREDENTIAL_TARGET_PREFIX: &str = "xiansuo-private-assistant/account/";
/// 一次取钥默认超时秒数。
const DEFAULT_CAPTURE_TIMEOUT_SECS: u64 = 60;
/// 首次登录捕获到密钥后，等待微信落盘 `session.db` 的最长轮询时长。
const DEFAULT_POST_CAPTURE_DB_WAIT: Duration = Duration::from_secs(5);
/// 等待 `session.db` 落盘的轮询步长。
const POST_CAPTURE_DB_POLL_INTERVAL: Duration = Duration::from_millis(150);
/// 允许内联返回 base64 预览图的最大字节数（4 MiB）。
const MAX_PREVIEW_BYTES: usize = 4 * 1024 * 1024;
/// 一次查询返回联系人/会话/消息/朋友圈的安全上限。
const MAX_LIST_LIMIT: usize = 500;

/// 写入 Windows Credential Manager 的加密凭据载荷（自定义 `Debug` 绝不回显任何密钥）。
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountSecrets {
    version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    db_key_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image_xor_key: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image_aes_key: Option<String>,
}

impl fmt::Debug for AccountSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountSecrets")
            .field("version", &self.version)
            .field("has_db_key", &self.db_key_hex.is_some())
            .field("has_image_xor_key", &self.image_xor_key.is_some())
            .field("has_image_aes_key", &self.image_aes_key.is_some())
            .finish()
    }
}

/// 一次取钥抽象接口（生产环境接入 MIT `WxKey`，单元测试可注入受控假实现验证门禁拦截顺序）。
pub trait DbKeyCapturer: Send + Sync {
    /// 执行一次受控取钥并返回 64 位小写十六进制数据库密钥。
    ///
    /// # Errors
    ///
    /// 找不到运行中的微信进程、用户取消、超时或权限不足时返回结构化 [`CommandError`]。
    fn capture(
        &self,
        pid: Option<u32>,
        timeout: Duration,
    ) -> Result<String, CommandError>;

    /// 中断正在进行中的取钥并最多等待 `timeout` 直到调试器恢复寄存器且解除附加。
    fn interrupt_and_wait(&self, _timeout: Duration) -> bool {
        false
    }
}

/// 从已按「根进程优先」排序的 `Weixin.exe` PID 列表中，选出首个实际加载了 `Weixin.dll` 且可探测特征码的进程。
///
/// # Errors
///
/// 候选列表为空时返回 `WECHAT_PROCESS_NOT_RUNNING`；若全部候选均无法探测，则返回最具可操作性的错误。
pub fn select_capturable_weixin_pid(
    pids: &[u32],
    mut inspect: impl FnMut(u32) -> Result<(), String>,
) -> Result<u32, CommandError> {
    if pids.is_empty() {
        return Err(CommandError {
            code: "WECHAT_PROCESS_NOT_RUNNING".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "未检测到正在运行的微信 4.x（Weixin.exe），本助手不会私自拉起微信。".into(),
            recoverable: true,
            next_action: "请先手动打开微信 4.x（未登录状态或准备重新登录），再点击一次取钥。".into(),
        });
    }

    let mut saw_access_denied = false;
    let mut saw_not_ready = false;
    let mut last_detail = String::new();
    for &candidate in pids {
        if candidate == 0 {
            continue;
        }
        match inspect(candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) => {
                if err.contains("ACCESS_DENIED") {
                    saw_access_denied = true;
                } else if err.contains("is not loaded yet") || err.contains("os error 24") {
                    saw_not_ready = true;
                }
                last_detail = err;
            }
        }
    }

    if saw_access_denied {
        return Err(CommandError {
            code: "CAPTURE_ACCESS_DENIED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "系统拒绝检查微信进程模块（可能是权限不足或被安全软件拦截）。".into(),
            recoverable: true,
            next_action: "请确认以与微信相同的权限级别运行，或放行后重试。".into(),
        });
    }
    if saw_not_ready {
        return Err(CommandError {
            code: "WECHAT_NOT_READY".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "已发现微信进程，但尚未检测到已加载 Weixin.dll 的主进程。".into(),
            recoverable: true,
            next_action: "请等待微信 4.x 主界面完全打开后重试一次取钥。".into(),
        });
    }
    Err(CommandError {
        code: "CAPTURE_FAILED".into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
        message: format!("未找到可定位数据库密钥入口的微信主进程：{last_detail}"),
        recoverable: true,
        next_action: "请确认运行的是 Windows x64 微信 4.x 后重试，或导入本地 64 位密钥。".into(),
    })
}

/// 生产环境 Windows x64 一次取钥实现（复用 MIT `xpa_native::wxkey::WxKey`）。
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsWxKeyCapturer;

impl DbKeyCapturer for WindowsWxKeyCapturer {
    fn capture(
        &self,
        pid: Option<u32>,
        timeout: Duration,
    ) -> Result<String, CommandError> {
        let wxkey = WxKey::new().map_err(|err| CommandError {
            code: "CAPTURE_INIT_FAILED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: format!("无法初始化一次取钥模块：{err}"),
            recoverable: true,
            next_action: "请确认正在 Windows x64 环境下运行后重试。".into(),
        })?;

        if !wxkey.is_available() {
            return Err(CommandError {
                code: "CAPTURE_UNSUPPORTED".into(),
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                message: "当前系统架构不支持 Windows x64 一次取钥。".into(),
                recoverable: true,
                next_action: "请在 Windows x64 设备执行一次取钥，或导入本地 64 位只读密钥。".into(),
            });
        }

        let target_pid = match pid {
            Some(explicit_pid) if explicit_pid > 0 => explicit_pid,
            _ => {
                let pids = find_running_weixin_pids().map_err(|err| CommandError {
                    code: "PROCESS_LOOKUP_FAILED".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: format!("无法检测运行中的微信进程：{err}"),
                    recoverable: true,
                    next_action: "请确认已启动微信 4.x 后重试。".into(),
                })?;
                select_capturable_weixin_pid(&pids, |candidate_pid| {
                    #[cfg(all(windows, target_arch = "x86_64"))]
                    {
                        xpa_native::windows_db_key::Hook::inspect(candidate_pid)
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    }
                    #[cfg(not(all(windows, target_arch = "x86_64")))]
                    {
                        let _ = candidate_pid;
                        Err("Windows x64 is required".into())
                    }
                })?
            }
        };

        let mut on_status = |_msg: &str, _level: i32| {};
        let mut on_tick = |_left_secs: u64| {};
        wxkey
            .get_db_key_with_tick(target_pid, timeout, &mut on_status, &mut on_tick)
            .map_err(map_db_key_error)
    }

    fn interrupt_and_wait(&self, timeout: Duration) -> bool {
        interrupt_capture_and_wait(timeout)
    }
}

fn map_db_key_error(err: DbKeyError) -> CommandError {
    match err {
        DbKeyError::Interrupted => CommandError {
            code: "USER_CANCELLED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "已安全取消本次取钥并解除对微信的临时附加，未留下任何常驻钩子。".into(),
            recoverable: true,
            next_action: "需要连接时可随时重新发起一次取钥，或直接导入本地密钥。".into(),
        },
        DbKeyError::AccessDenied(_) => CommandError {
            code: "CAPTURE_ACCESS_DENIED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "系统拒绝访问微信进程（可能是权限不足或被安全软件拦截）。".into(),
            recoverable: true,
            next_action: "请确认以与微信相同的权限级别运行，或临时放行后重试。".into(),
        },
        DbKeyError::Timeout => CommandError {
            code: "CAPTURE_TIMEOUT".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "等待超时，未捕获到数据库密钥（微信可能尚未登录或未触发开库）。".into(),
            recoverable: true,
            next_action: "请在点击取钥后立即登录（或重启登录）微信 4.x。".into(),
        },
        DbKeyError::NotReady(_) => CommandError {
            code: "WECHAT_NOT_READY".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "微信正在启动中，核心模块尚未加载就绪。".into(),
            recoverable: true,
            next_action: "等待微信界面完全打开后重试一次取钥。".into(),
        },
        DbKeyError::Unsupported(detail) => CommandError {
            code: "CAPTURE_UNSUPPORTED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: format!("当前环境或微信版本暂不支持在线取钥：{detail}"),
            recoverable: true,
            next_action: "请检查微信版本门禁或手动导入本地 64 位只读密钥。".into(),
        },
        DbKeyError::Other(detail) => CommandError {
            code: "CAPTURE_FAILED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: format!("一次取钥未能完成：{detail}"),
            recoverable: true,
            next_action: "请确认微信 4.x 正常运行后重试，或手动导入本地密钥。".into(),
        },
    }
}

/// 纯磁盘发现的单个微信 4.x 账号摘要。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountInfo {
    /// 账号目录名（用于界面切换与账号定位）。
    pub account_id: String,
    /// 账号目录的脱敏指纹（16 位十六进制 SHA-256 前缀，用作本机凭据库目标名）。
    pub account_fingerprint: String,
    /// 是否存在 `db_storage/session/session.db`。
    pub has_session_db: bool,
    /// 是否存在 `db_storage/contact/contact.db`。
    pub has_contact_db: bool,
    /// 是否存在 `db_storage/sns/sns.db`。
    pub has_sns_db: bool,
    /// 检测到的消息分片数据库数量（`message_*.db`）。
    pub message_db_count: usize,
    /// 本机凭据库中是否已加密保存 64 位数据库密钥。
    pub has_stored_db_key: bool,
    /// 本机凭据库中是否已加密保存纯硬盘推导出的图片密钥。
    pub has_stored_image_keys: bool,
}

/// Windows 环境纯磁盘体检入参。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsEnvironmentProbeRequest {
    /// 可选自定义微信安装目录（留空时自动从只读注册表与常见安装目录探测）。
    #[serde(default)]
    pub install_dir: Option<String>,
    /// 可选自定义 `xwechat_files` 数据目录（留空时自动探测）。
    #[serde(default)]
    pub data_dir: Option<String>,
    /// 可选指定账号目录名（留空时默认选第一个有效账号）。
    #[serde(default)]
    pub account_id: Option<String>,
    /// 可选自定义 `kvcomm` 目录列表（留空时使用默认路径）。
    #[serde(default)]
    pub kvcomm_dirs: Option<Vec<String>>,
    /// 用户是否已显式确认黄灯版本风险。
    #[serde(default)]
    pub yellow_risk_acknowledged: bool,
}

/// Windows 环境纯磁盘体检结果（绝不接触微信进程、绝不泄露密钥原文）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsEnvironmentReport {
    /// 操作系统标识。
    pub platform: String,
    /// 当前顶层四态。
    pub state: RuntimeReadinessState,
    /// 是否检测到本机微信程序。
    pub wechat_installed: bool,
    /// 是否检测到本机微信 4.x 数据目录及至少一个有效账号库。
    pub data_dir_exists: bool,
    /// 红 / 黄 / 绿版本安全门禁结果。
    pub version_gate: VersionGateDecision,
    /// 版本号来源标识（纯磁盘）。
    pub version_source: VersionDetectionSource,
    /// 恒为 `false`：纯磁盘体检绝不启动或附加微信进程。
    pub process_touched: bool,
    /// 恒为 `true`：全程按页内存只读打开，绝不写回微信文件。
    pub read_only_mode: bool,
    /// 当前启用的本机凭据存储后端名。
    pub storage_backend: String,
    /// 发现的本地账号列表。
    pub accounts: Vec<AccountInfo>,
    /// 当前选中的账号目录名。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_account_id: Option<String>,
    /// 检测到的 `kvcomm` 缓存目录数量（用于纯硬盘图片密钥推导）。
    pub kvcomm_dirs_found: usize,
    /// 面向用户的总结说明。
    pub summary: String,
    /// 建议下一步动作。
    pub next_action: String,
    /// 逐项体检明细。
    pub checks: Vec<DiagnosticCheck>,
}

/// 发起一次取钥（受红/黄/绿门禁前置保护）的请求载荷。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureWindowsKeyRequest {
    /// 可选自定义微信安装目录。
    #[serde(default)]
    pub install_dir: Option<String>,
    /// 可选自定义 `xwechat_files` 数据目录。
    #[serde(default)]
    pub data_dir: Option<String>,
    /// 可选目标账号目录名。
    #[serde(default)]
    pub account_id: Option<String>,
    /// 黄灯版本是否已由用户显式勾选确认。
    #[serde(default)]
    pub yellow_risk_acknowledged: bool,
    /// 用户是否在黄灯确认弹窗中选择了「取消」（为 `true` 时直接安全返回且不碰进程）。
    #[serde(default)]
    pub user_cancelled: bool,
    /// 等待捕获超时秒数（默认 60 秒，限制在 1..=300 秒）。
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// 可选显式指定运行中的 `Weixin.exe` PID（留空时在门禁放行后自动查找）。
    #[serde(default)]
    pub pid: Option<u32>,
}

/// 一次取钥成功并写入 Windows 凭据库后的脱敏回执（绝不回显密钥原文）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureWindowsKeyResult {
    /// 绑定的账号目录名。
    pub account_id: String,
    /// 账号脱敏指纹。
    pub account_fingerprint: String,
    /// 顶层状态（成功路径恒为 `ready`）。
    pub state: RuntimeReadinessState,
    /// 凭据加密持久化后端名（Windows 上为 `windows_credential_manager`）。
    pub storage_backend: String,
    /// 密钥长度校验（恒为 64）。
    pub key_hex_length: usize,
    /// 是否已使用只读 `cipher_vfs` 验通 `session.db`。
    pub verified_offline: bool,
    /// 实测捕获的微信版本号。
    pub wechat_version: String,
    /// 对应的版本门禁级别（绿灯或已确认的黄灯）。
    pub version_level: VersionGateLevel,
    /// 捕获完成后是否已立即解除临时附加、零常驻挂钩（恒为 `true`）。
    pub process_detached: bool,
    /// 面向用户的成功说明。
    pub summary: String,
}

/// 手动保存/校验 64 位数据库密钥的请求载荷。
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveAccountKeyRequest {
    /// 可选自定义 `xwechat_files` 数据目录。
    #[serde(default)]
    pub data_dir: Option<String>,
    /// 可选账号目录名。
    #[serde(default)]
    pub account_id: Option<String>,
    /// 用户提供的 64 位十六进制数据库密钥（仅在内存校验并加密存入系统凭据库，绝不写日志）。
    pub db_key_hex: String,
}

impl fmt::Debug for SaveAccountKeyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveAccountKeyRequest")
            .field("has_data_dir", &self.data_dir.is_some())
            .field("account_id", &self.account_id)
            .field("db_key_hex", &"<redacted>")
            .finish()
    }
}

/// 保存密钥成功回执（不回显密钥原文）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveAccountKeyResult {
    /// 账号目录名。
    pub account_id: String,
    /// 账号脱敏指纹。
    pub account_fingerprint: String,
    /// 顶层状态（恒为 `ready`）。
    pub state: RuntimeReadinessState,
    /// 凭据存储后端名。
    pub storage_backend: String,
    /// 密钥长度（恒为 64）。
    pub key_hex_length: usize,
    /// 是否已通过只读 `session.db` 解密校验。
    pub verified_offline: bool,
    /// 成功说明。
    pub summary: String,
}

/// 删除已缓存本机凭据的请求。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteAccountKeyRequest {
    /// 可选自定义 `xwechat_files` 数据目录。
    #[serde(default)]
    pub data_dir: Option<String>,
    /// 可选账号目录名。
    #[serde(default)]
    pub account_id: Option<String>,
}

/// 删除凭据回执。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteAccountKeyResult {
    /// 账号目录名。
    pub account_id: String,
    /// 是否原本存在并已清除。
    pub deleted: bool,
    /// 凭据存储后端名。
    pub storage_backend: String,
    /// 删除后状态（恒为 `key_missing_or_invalid`）。
    pub state: RuntimeReadinessState,
}

/// 纯离线只读查询公共账号定位参数（不接触微信进程，关掉微信即可工作）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineAccountRequest {
    /// 可选自定义 `xwechat_files` 数据目录。
    #[serde(default)]
    pub data_dir: Option<String>,
    /// 可选账号目录名。
    #[serde(default)]
    pub account_id: Option<String>,
}

/// 离线只读会话打开后的总览摘要。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineSessionSummary {
    /// 账号目录名。
    pub account_id: String,
    /// 账号脱敏指纹。
    pub account_fingerprint: String,
    /// 当前状态（恒为 `ready`）。
    pub state: RuntimeReadinessState,
    /// 恒为 `true`：只读 `cipher_vfs` 打开。
    pub read_only_mode: bool,
    /// 恒为 `true`：已验通纯离线只读查询。
    pub offline_verified: bool,
    /// 恒为 `false`：全程未接触微信进程。
    pub process_touched: bool,
    /// 密钥来源凭据存储后端。
    pub storage_backend: String,
    /// 可读联系人数量。
    pub contact_count: usize,
    /// 可读会话数量。
    pub session_count: usize,
    /// 可读朋友圈条目总数。
    pub moment_count: usize,
    /// 是否已保存纯硬盘推导出的图片密钥。
    pub has_image_keys: bool,
}

/// 联系人查询入参。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListContactsRequest {
    /// 可选自定义 `xwechat_files` 数据目录。
    #[serde(default)]
    pub data_dir: Option<String>,
    /// 可选账号目录名。
    #[serde(default)]
    pub account_id: Option<String>,
    /// 可选按备注/昵称/微信号关键字过滤。
    #[serde(default)]
    pub keyword: Option<String>,
    /// 返回条数上限（默认 100，最大 500）。
    #[serde(default)]
    pub limit: Option<usize>,
}

/// 只读联系人摘要。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactSummary {
    /// 联系人用户名。
    pub username: String,
    /// 优先展示名（备注 → 昵称 → 微信号 → 用户名）。
    pub display_name: String,
    /// 昵称。
    pub nick_name: String,
    /// 备注。
    pub remark: String,
    /// 微信号别名。
    pub alias: String,
    /// 微信联系人类型值。
    pub local_type: i64,
    /// 是否为群聊。
    pub is_group: bool,
}

/// 只读会话列表查询入参。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListSessionsRequest {
    /// 可选自定义 `xwechat_files` 数据目录。
    #[serde(default)]
    pub data_dir: Option<String>,
    /// 可选账号目录名。
    #[serde(default)]
    pub account_id: Option<String>,
    /// 返回条数上限（默认 50，最大 500）。
    #[serde(default)]
    pub limit: Option<usize>,
}

/// 只读会话条目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSessionSummary {
    /// 会话用户名（好友 wxid 或群 `@chatroom`）。
    pub username: String,
    /// 显示名。
    pub display_name: String,
    /// 最后一条消息摘要。
    pub summary: String,
    /// 最后消息时间戳（秒）。
    pub last_timestamp: i64,
    /// 未读数。
    pub unread_count: i64,
    /// 最后一条消息类型。
    pub last_msg_type: i64,
}

/// 只读聊天消息分页查询入参。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListMessagesRequest {
    /// 可选自定义 `xwechat_files` 数据目录。
    #[serde(default)]
    pub data_dir: Option<String>,
    /// 可选账号目录名。
    #[serde(default)]
    pub account_id: Option<String>,
    /// 会话用户名。
    pub session_id: String,
    /// 页大小（默认 50，最大 500）。
    #[serde(default)]
    pub limit: Option<usize>,
    /// 偏移量（默认 0）。
    #[serde(default)]
    pub offset: Option<usize>,
}

/// 只读聊天消息条目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatMessageItem {
    /// 本地消息 ID。
    pub local_id: i64,
    /// 服务器消息 ID 字符串。
    pub server_id: String,
    /// 发送时间戳（秒）。
    pub create_time: i64,
    /// 消息类型。
    pub local_type: i64,
    /// 是否由本人发送。
    pub is_send: bool,
    /// 发送者用户名。
    pub sender_username: String,
    /// 发送者显示名。
    pub sender_name: String,
    /// 解析后的可读内容。
    pub parsed_content: String,
    /// 图片 MD5（若有）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_md5: Option<String>,
    /// 图片 `.dat` 文件名（若有）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_dat_name: Option<String>,
}

/// 只读朋友圈分页查询入参。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListMomentsRequest {
    /// 可选自定义 `xwechat_files` 数据目录。
    #[serde(default)]
    pub data_dir: Option<String>,
    /// 可选账号目录名。
    #[serde(default)]
    pub account_id: Option<String>,
    /// 可选按发布者过滤。
    #[serde(default)]
    pub usernames: Vec<String>,
    /// 可选关键字过滤。
    #[serde(default)]
    pub keyword: Option<String>,
    /// 页大小（默认 50，最大 500）。
    #[serde(default)]
    pub limit: Option<usize>,
    /// 偏移量（默认 0）。
    #[serde(default)]
    pub offset: Option<usize>,
}

/// 只读朋友圈分页结果。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MomentsPage {
    /// 本页返回的动态条数。
    pub total_returned: usize,
    /// 动态条目（已补全昵称、点赞、评论与媒体元数据）。
    pub posts: Vec<SnsPost>,
    /// 恒为 `true`：纯离线只读。
    pub offline_only: bool,
    /// 恒为 `false`：零进程接触。
    pub process_touched: bool,
}

/// 纯硬盘图片密钥推导请求。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeriveImageKeysRequest {
    /// 可选自定义 `xwechat_files` 数据目录。
    #[serde(default)]
    pub data_dir: Option<String>,
    /// 可选账号目录名。
    #[serde(default)]
    pub account_id: Option<String>,
    /// 可选显式传入账号 `wxid`（留空时从账号目录名自动清洗）。
    #[serde(default)]
    pub wxid: Option<String>,
    /// 可选自定义 `kvcomm` 目录列表（留空时自动读取本机默认 `net*/kvcomm`）。
    #[serde(default)]
    pub kvcomm_dirs: Option<Vec<String>>,
    /// 可选样本扫描条目预算（默认 [`DEFAULT_SCAN_BUDGET`]）。
    #[serde(default)]
    pub scan_budget: Option<usize>,
}

/// 纯硬盘图片密钥推导并加密落盘的脱敏回执（绝不回显 AES 密钥原文）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeriveImageKeysResult {
    /// 账号目录名。
    pub account_id: String,
    /// 两个密钥是否均通过完整 JPEG 解码与尾段 XOR 校验。
    pub verified: bool,
    /// XOR 密钥是否经过完整尾段验证。
    pub xor_verified: bool,
    /// 验证方式（`jpeg_decode_and_xor_tail` 或 `aes_header_only`）。
    pub verification: String,
    /// 匹配到的 `kvcomm` 来源文件数。
    pub sources_count: usize,
    /// 凭据加密存储后端名。
    pub storage_backend: String,
    /// 是否已加密存入系统凭据库。
    pub stored_in_vault: bool,
    /// 恒为 `false`：纯硬盘推导，绝不接触微信进程。
    pub process_touched: bool,
}

/// 纯内存只读解密账号目录内 `.dat` 图片的请求。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptImageRequest {
    /// 可选自定义 `xwechat_files` 数据目录。
    #[serde(default)]
    pub data_dir: Option<String>,
    /// 可选账号目录名。
    #[serde(default)]
    pub account_id: Option<String>,
    /// 相对于账号目录（或位于账号目录内部）的 `.dat` 文件路径。
    pub image_path: String,
    /// 若凭据库尚未缓存图片密钥，是否允许先执行一次纯硬盘自动推导。
    #[serde(default)]
    pub auto_derive: bool,
    /// 可选自定义 `kvcomm` 目录列表（仅在 `auto_derive == true` 时使用）。
    #[serde(default)]
    pub kvcomm_dirs: Option<Vec<String>>,
    /// 是否返回内联 base64 `data:` 预览地址（超过 4 MiB 自动省略）。
    #[serde(default)]
    pub include_preview_data_url: bool,
}

/// 图片纯内存解密结果（原 `.dat` 文件零修改、不写临时明文文件）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptImageResult {
    /// 识别出的图片扩展名（如 `.jpg` / `.png` / `.gif` / `.webp`）。
    pub ext: String,
    /// 对应的 MIME 类型（如 `image/jpeg`）。
    pub mime_type: String,
    /// 解密后图像字节数。
    pub byte_length: usize,
    /// 原始 `.dat` 是否为微信 WXGF 容器（已自动解包转码为 JPEG）。
    pub was_wxgf: bool,
    /// 是否通过真实图片文件头魔数验证。
    pub verified_magic: bool,
    /// 解密结果字节的 SHA-256 十六进制摘要（用于防篡改校验）。
    pub sha256_hex: String,
    /// 可选 base64 Data URL 预览。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview_data_url: Option<String>,
    /// 恒为 `false`：纯硬盘解密，零进程接触。
    pub process_touched: bool,
    /// 恒为 `true`：未修改微信原始 `.dat` 文件。
    pub source_untouched: bool,
}

/// 内部已定位的本地账号记录。
#[derive(Clone, Debug)]
struct ResolvedAccount {
    info: AccountInfo,
    dir: PathBuf,
    credential_target: String,
}

fn account_fingerprint_for(dir: &Path) -> String {
    let canonical = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let normalized = canonical.to_string_lossy().to_ascii_lowercase();
    let digest = Sha256::new()
        .chain_update(b"xpa-acct-v1:")
        .chain_update(normalized.as_bytes())
        .finalize();
    let mut hex_out = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex_out, "{b:02x}");
    }
    hex_out
}

fn credential_target_for(fingerprint: &str) -> String {
    format!("{CREDENTIAL_TARGET_PREFIX}{fingerprint}")
}

fn load_secrets(store: &dyn CredentialBackend, target: &str) -> Result<Option<AccountSecrets>, CommandError> {
    let raw = store.load(target).map_err(|err| CommandError {
        code: "CREDENTIAL_STORE_ERROR".into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
        message: format!("读取本机凭据库失败：{err}"),
        recoverable: true,
        next_action: "请检查 Windows 凭据管理器服务是否正常后重试。".into(),
    })?;
    let Some(bytes) = raw else {
        return Ok(None);
    };
    let parsed: AccountSecrets = serde_json::from_slice(&bytes).map_err(|_| CommandError {
        code: "KEY_INVALID_FORMAT".into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
        message: "本机凭据库中保存的密钥记录已损坏或格式无效。".into(),
        recoverable: true,
        next_action: "请清除本机凭据后重新执行一次取钥或重新导入 64 位密钥。".into(),
    })?;
    Ok(Some(parsed))
}

fn save_secrets(
    store: &dyn CredentialBackend,
    target: &str,
    secrets: &AccountSecrets,
) -> Result<(), CommandError> {
    let mut bytes = serde_json::to_vec(secrets).map_err(|err| CommandError {
        code: "CREDENTIAL_SERIALIZE_ERROR".into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
        message: format!("序列化凭据记录失败：{err}"),
        recoverable: true,
        next_action: "请重试保存凭据。".into(),
    })?;
    let res = store.save(target, &bytes);
    zeroize_bytes(&mut bytes);
    res.map_err(|err| CommandError {
        code: "CREDENTIAL_STORE_ERROR".into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
        message: format!("写入本机加密凭据库失败：{err}"),
        recoverable: true,
        next_action: "请确认当前用户有权访问 Windows 凭据管理器后重试。".into(),
    })
}

fn count_message_dbs(db_storage: &Path) -> usize {
    let msg_dir = db_storage.join("message");
    let Ok(entries) = std::fs::read_dir(msg_dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            entry.file_type().is_ok_and(|ft| ft.is_file())
                && name.starts_with("message_")
                && name.ends_with(".db")
                && !name.contains("fts")
        })
        .count()
}

fn inspect_account_dir(dir: &Path, store: &dyn CredentialBackend) -> Option<ResolvedAccount> {
    let db_storage = dir.join("db_storage");
    let session_db = db_storage.join("session").join("session.db");
    if !session_db.is_file() {
        return None;
    }
    let account_id = dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())?;
    let fingerprint = account_fingerprint_for(dir);
    let target = credential_target_for(&fingerprint);
    let stored = load_secrets(store, &target).ok().flatten();
    let has_stored_db_key = stored
        .as_ref()
        .and_then(|s| s.db_key_hex.as_deref())
        .is_some_and(|k| !k.trim().is_empty());
    let has_stored_image_keys = stored
        .as_ref()
        .is_some_and(|s| s.image_xor_key.is_some() && s.image_aes_key.is_some());

    let info = AccountInfo {
        account_id,
        account_fingerprint: fingerprint,
        has_session_db: true,
        has_contact_db: db_storage.join("contact").join("contact.db").is_file(),
        has_sns_db: db_storage.join("sns").join("sns.db").is_file(),
        message_db_count: count_message_dbs(&db_storage),
        has_stored_db_key,
        has_stored_image_keys,
    };
    Some(ResolvedAccount {
        info,
        dir: dir.to_path_buf(),
        credential_target: target,
    })
}

fn discover_accounts(data_root: &Path, store: &dyn CredentialBackend) -> Vec<ResolvedAccount> {
    if !data_root.is_dir() {
        return Vec::new();
    }

    // 兼容用户直接选中单个账号目录（目录内直接包含 db_storage/session/session.db）。
    if let Some(single) = inspect_account_dir(data_root, store) {
        return vec![single];
    }

    let Ok(entries) = std::fs::read_dir(data_root) else {
        return Vec::new();
    };
    let mut accounts = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name_lower.starts_with('.')
            || matches!(name_lower.as_str(), "all_users" | "wmpf" | "backup" | "applet")
        {
            continue;
        }
        if let Some(acct) = inspect_account_dir(&entry.path(), store) {
            accounts.push(acct);
        }
    }
    accounts.sort_by(|a, b| a.info.account_id.cmp(&b.info.account_id));
    accounts
}

fn resolve_target_account(
    data_dir: Option<&str>,
    account_id: Option<&str>,
    store: &dyn CredentialBackend,
) -> Result<(PathBuf, ResolvedAccount), CommandError> {
    let data_override = data_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let data_root = discover_windows_data_root(data_override.as_deref()).ok_or_else(|| {
        CommandError {
            code: "ENV_UNREADY".into(),
            state: RuntimeReadinessState::EnvUnready,
            message: "未检测到本地微信 4.x 数据目录（xwechat_files）。".into(),
            recoverable: true,
            next_action: "请确认本机已安装并登录过微信 4.x，或手动指定 xwechat_files 目录。".into(),
        }
    })?;

    let mut accounts = discover_accounts(&data_root, store);
    if accounts.is_empty() {
        return Err(CommandError {
            code: "ENV_UNREADY".into(),
            state: RuntimeReadinessState::EnvUnready,
            message: "已找到数据目录，但其中尚未检测到任何微信 4.x 账号数据库（session.db）。".into(),
            recoverable: true,
            next_action: "请先在微信 4.x 中完成登录并等待本地库初始化后再重试。".into(),
        });
    }

    let selected = match account_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(wanted) => accounts
            .into_iter()
            .find(|a| a.info.account_id == wanted)
            .ok_or_else(|| CommandError {
                code: "ACCOUNT_NOT_FOUND".into(),
                state: RuntimeReadinessState::EnvUnready,
                message: "未在本地微信数据目录中找到指定的账号条目。".into(),
                recoverable: true,
                next_action: "请重新执行环境检测并从已发现的账号列表中选择。".into(),
            })?,
        None => {
            let preferred_idx = accounts
                .iter()
                .position(|a| a.info.has_stored_db_key)
                .unwrap_or(0);
            accounts.swap_remove(preferred_idx)
        }
    };

    Ok((data_root, selected))
}

fn verify_key_against_account(account_dir: &Path, key_hex: &str) -> Result<Wcdb, CommandError> {
    let trimmed = key_hex.trim();
    if !is_valid_db_key_hex(trimmed) {
        return Err(CommandError {
            code: "KEY_INVALID_FORMAT".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "数据库密钥格式无效（必须为 64 位十六进制字符串）。".into(),
            recoverable: true,
            next_action: "请检查密钥是否为完整 64 位十六进制字符串后重试。".into(),
        });
    }
    let mut wcdb = Wcdb::new();
    let wxid_hint = account_dir
        .file_name()
        .map(|n| clean_account_dir_name(&n.to_string_lossy()));
    wcdb.open(account_dir, trimmed, wxid_hint.as_deref())
        .map_err(|_| CommandError {
            code: "KEY_VERIFICATION_FAILED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "数据库密钥与当前账号的本地 SQLCipher 库不匹配（无法按页解密 session.db）。".into(),
            recoverable: true,
            next_action: "请清除错误密钥，重新执行一次取钥或核对所选账号与 64 位密钥是否一致。".into(),
        })?;
    Ok(wcdb)
}

fn open_account_with_stored_key(
    account: &ResolvedAccount,
    store: &dyn CredentialBackend,
) -> Result<(Wcdb, AccountSecrets), CommandError> {
    let secrets = load_secrets(store, &account.credential_target)?.ok_or_else(|| CommandError {
        code: "KEY_MISSING".into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
        message: "本机凭据库中尚未保存该账号的 64 位只读密钥。".into(),
        recoverable: true,
        next_action: "请先完成一次取钥（或导入本地密钥）后再进行离线只读浏览。".into(),
    })?;
    let key = secrets
        .db_key_hex
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| CommandError {
            code: "KEY_MISSING".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "本机凭据记录中缺少数据库密钥。".into(),
            recoverable: true,
            next_action: "请执行一次取钥或导入 64 位数据库密钥。".into(),
        })?;
    let wcdb = verify_key_against_account(&account.dir, key)?;
    Ok((wcdb, secrets))
}

fn resolve_kvcomm_dirs(override_dirs: Option<&[String]>) -> Vec<PathBuf> {
    match override_dirs {
        Some(list) if !list.is_empty() => list
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .collect(),
        _ => default_kvcomm_dirs(),
    }
}

/// 纯磁盘执行 Windows 环境与红/黄/绿安全版本体检（绝不启动或接触微信进程）。
#[must_use]
pub fn probe_windows_environment(
    req: &WindowsEnvironmentProbeRequest,
    store: &dyn CredentialBackend,
) -> WindowsEnvironmentReport {
    let install_override = req
        .install_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let data_override = req
        .data_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let install: WindowsWeChatInstall = discover_windows_wechat_install(install_override.as_deref());
    let data_root = discover_windows_data_root(data_override.as_deref());
    let resolved_accounts = data_root
        .as_deref()
        .map(|root| discover_accounts(root, store))
        .unwrap_or_default();
    let data_dir_exists = data_root.is_some() && !resolved_accounts.is_empty();
    let kvcomm_dirs_found = resolve_kvcomm_dirs(req.kvcomm_dirs.as_deref()).len();

    let selected = match req.account_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(wanted) => resolved_accounts.iter().find(|a| a.info.account_id == wanted),
        None => resolved_accounts
            .iter()
            .find(|a| a.info.has_stored_db_key)
            .or_else(|| resolved_accounts.first()),
    };
    let selected_account_id = selected.map(|a| a.info.account_id.clone());
    let accounts: Vec<AccountInfo> = resolved_accounts.iter().map(|a| a.info.clone()).collect();
    let version_gate = evaluate_windows_version_gate(install.version.as_deref());

    let mut checks = vec![
        DiagnosticCheck {
            id: "wechat_install".into(),
            label: "本机微信程序（纯磁盘检测）".into(),
            passed: install.installed,
            detail: if install.installed {
                format!(
                    "已通过纯磁盘方式识别微信安装（版本：{}，零接触进程）",
                    install.version.as_deref().unwrap_or("未知")
                )
            } else {
                "未检测到本机微信安装程序".into()
            },
        },
        DiagnosticCheck {
            id: "data_dir".into(),
            label: "本地微信 4.x 数据目录".into(),
            passed: data_dir_exists,
            detail: if data_dir_exists {
                format!("已检测到 {} 个可只读账号库（零写入）", accounts.len())
            } else {
                "未检测到包含有效 session.db 的本地微信 4.x 数据目录".into()
            },
        },
        DiagnosticCheck {
            id: "kvcomm_cache".into(),
            label: "纯硬盘图片密钥缓存目录".into(),
            passed: kvcomm_dirs_found > 0,
            detail: if kvcomm_dirs_found > 0 {
                format!("已发现 {kvcomm_dirs_found} 个 kvcomm 缓存目录，可纯硬盘推导图片密钥")
            } else {
                "暂未发现默认 kvcomm 目录（可后续指定或在微信查看图片后重试）".into()
            },
        },
    ];

    let has_stored_key = selected.is_some_and(|a| a.info.has_stored_db_key);

    // 1. 环境未就绪：无有效数据目录，或者未安装微信程序且本机凭据库亦无离线密钥。
    if !data_dir_exists || (!install.installed && !has_stored_key) {
        let summary = if !data_dir_exists && !install.installed {
            "未检测到本机微信程序及 4.x 数据目录，请先安装并登录微信 4.x。".into()
        } else if !data_dir_exists {
            "未检测到包含账号数据库的微信 4.x 数据目录（xwechat_files）。".into()
        } else {
            "未检测到本机微信安装程序，无法执行版本体检与一次取钥。".into()
        };
        return WindowsEnvironmentReport {
            platform: "windows".into(),
            state: RuntimeReadinessState::EnvUnready,
            wechat_installed: install.installed,
            data_dir_exists,
            version_gate,
            version_source: install.source,
            process_touched: false,
            read_only_mode: true,
            storage_backend: store.backend_name().into(),
            accounts,
            selected_account_id,
            kvcomm_dirs_found,
            summary,
            next_action: "确认本机微信 4.x 已安装且存在数据目录，或手动选择安装目录与 xwechat_files 路径后重新体检。".into(),
            checks,
        };
    }

    // 2. 先检查当前选中账号是否已存在有效且可纯离线验通的本机密钥（关掉微信/重启应用后无需再次确认黄灯即可离线只读）。
    let offline_open_result = selected.map(|acct| open_account_with_stored_key(acct, store));
    let offline_ready = offline_open_result.as_ref().is_some_and(Result::is_ok);

    // 3. 版本安全门禁（检测到安装程序时保留真实红/黄/绿判定；已验通离线密钥的黄灯版本允许离线 Ready，仅再次取钥需确认）。
    if install.installed {
        match version_gate.level {
            VersionGateLevel::Red => {
                checks.push(DiagnosticCheck {
                    id: "version_gate".into(),
                    label: "微信红/黄/绿安全版本门禁".into(),
                    passed: false,
                    detail: version_gate.reason.clone(),
                });
                return WindowsEnvironmentReport {
                    platform: "windows".into(),
                    state: RuntimeReadinessState::VersionGated,
                    wechat_installed: true,
                    data_dir_exists,
                    version_gate,
                    version_source: install.source,
                    process_touched: false,
                    read_only_mode: true,
                    storage_backend: store.backend_name().into(),
                    accounts,
                    selected_account_id,
                    kvcomm_dirs_found,
                    summary: "当前 Windows 微信版本命中红灯安全拦截，已停止后续取钥操作。".into(),
                    next_action: "请升级或切换至受支持的微信 4.x 版本后再重新体检。".into(),
                    checks,
                };
            }
            VersionGateLevel::Yellow if !req.yellow_risk_acknowledged && !offline_ready => {
                checks.push(DiagnosticCheck {
                    id: "version_gate".into(),
                    label: "微信红/黄/绿安全版本门禁".into(),
                    passed: false,
                    detail: version_gate.reason.clone(),
                });
                return WindowsEnvironmentReport {
                    platform: "windows".into(),
                    state: RuntimeReadinessState::VersionGated,
                    wechat_installed: true,
                    data_dir_exists,
                    version_gate,
                    version_source: install.source,
                    process_touched: false,
                    read_only_mode: true,
                    storage_backend: store.backend_name().into(),
                    accounts,
                    selected_account_id,
                    kvcomm_dirs_found,
                    summary: "检测到未实测的微信 4.x 新版本（黄灯提醒），需显式确认风险后方可继续。".into(),
                    next_action: "勾选确认风险提示后继续，或直接取消安全退出。".into(),
                    checks,
                };
            }
            VersionGateLevel::Yellow if !req.yellow_risk_acknowledged && offline_ready => {
                checks.push(DiagnosticCheck {
                    id: "version_gate".into(),
                    label: "微信红/黄/绿安全版本门禁".into(),
                    passed: true,
                    detail: "当前微信 4.x 属黄灯版本（仅再次发起一次取钥时需勾选确认）；本机凭据库已有有效离线密钥，可直接离线只读".into(),
                });
            }
            VersionGateLevel::Green | VersionGateLevel::Yellow => {
                checks.push(DiagnosticCheck {
                    id: "version_gate".into(),
                    label: "微信红/黄/绿安全版本门禁".into(),
                    passed: true,
                    detail: if version_gate.level == VersionGateLevel::Green {
                        "绿灯放行：位于已验证的微信 4.x 安全区间".into()
                    } else {
                        "黄灯已由用户显式确认风险，允许执行一次取钥".into()
                    },
                });
            }
        }
    }

    // 4. 汇总本机凭据库与按页内存只读验库结果。
    let Some(open_res) = offline_open_result else {
        return WindowsEnvironmentReport {
            platform: "windows".into(),
            state: RuntimeReadinessState::EnvUnready,
            wechat_installed: install.installed,
            data_dir_exists: false,
            version_gate,
            version_source: install.source,
            process_touched: false,
            read_only_mode: true,
            storage_backend: store.backend_name().into(),
            accounts,
            selected_account_id: None,
            kvcomm_dirs_found,
            summary: "未找到指定的本地微信账号目录。".into(),
            next_action: "请从检测到的账号列表中重新选择。".into(),
            checks,
        };
    };

    match open_res {
        Ok((_wcdb, _secrets)) => {
            checks.push(DiagnosticCheck {
                id: "credential_vault".into(),
                label: "本机加密凭据与离线只读验通".into(),
                passed: true,
                detail: "已从本机加密凭据库读取密钥并通过只读 session.db 校验（关闭微信也可离线工作）".into(),
            });
            let summary = if install.installed
                && version_gate.level == VersionGateLevel::Yellow
                && !req.yellow_risk_acknowledged
            {
                "离线只读已就绪：已使用本机加密凭据库密钥验通本地库，关闭微信或重启应用均可直接浏览（当前微信 4.x 为黄灯版本，仅再次取钥需确认风险）。".into()
            } else {
                "只读连接已就绪：已通过安全门禁与离线验库，即使退出微信也可 100% 离线只读浏览。".into()
            };
            WindowsEnvironmentReport {
                platform: "windows".into(),
                state: RuntimeReadinessState::Ready,
                wechat_installed: install.installed,
                data_dir_exists: true,
                version_gate,
                version_source: install.source,
                process_touched: false,
                read_only_mode: true,
                storage_backend: store.backend_name().into(),
                accounts,
                selected_account_id,
                kvcomm_dirs_found,
                summary,
                next_action: "可直接查看联系人、聊天记录、朋友圈与纯硬盘解密图片。".into(),
                checks,
            }
        }
        Err(err) => {
            checks.push(DiagnosticCheck {
                id: "credential_vault".into(),
                label: "本机加密凭据与离线只读验通".into(),
                passed: false,
                detail: err.message.clone(),
            });
            WindowsEnvironmentReport {
                platform: "windows".into(),
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                wechat_installed: install.installed,
                data_dir_exists: true,
                version_gate,
                version_source: install.source,
                process_touched: false,
                read_only_mode: true,
                storage_backend: store.backend_name().into(),
                accounts,
                selected_account_id,
                kvcomm_dirs_found,
                summary: err.message,
                next_action: err.next_action,
                checks,
            }
        }
    }
}

/// 捕获到 64 位密钥后定位并验通对应的本地微信 4.x 账号目录：
/// - 显式传了 `account_id`：仅校验该账号；
/// - 未指定 `account_id`：遍历全部已发现账号，自动匹配能解开 `session.db` 的账号；
/// - 干净机首次登录刚触发开库时，`session.db` 可能有短暂落盘延迟，在 `wait_budget` 内有限轮询等待。
fn match_account_for_captured_key(
    data_dir: Option<&str>,
    account_id: Option<&str>,
    normalized_key: &str,
    store: &dyn CredentialBackend,
    wait_budget: Duration,
) -> Result<ResolvedAccount, CommandError> {
    if !is_valid_db_key_hex(normalized_key) {
        return Err(CommandError {
            code: "KEY_INVALID_FORMAT".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "捕获到的数据库密钥格式无效（必须为 64 位十六进制字符串）。".into(),
            recoverable: true,
            next_action: "请重试一次取钥或手动导入 64 位十六进制密钥。".into(),
        });
    }

    let data_override = data_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let wanted_id = account_id.map(str::trim).filter(|s| !s.is_empty());
    let deadline = Instant::now() + wait_budget;
    let mut saw_any_account = false;

    loop {
        if let Some(root) = discover_windows_data_root(data_override.as_deref()) {
            let accounts = discover_accounts(&root, store);
            if !accounts.is_empty() {
                saw_any_account = true;
            }

            if let Some(wanted) = wanted_id {
                if let Some(target) = accounts.into_iter().find(|a| a.info.account_id == wanted) {
                    // 目标账号的 session.db 已存在时立即校验，不匹配无需空等超时。
                    let _ = verify_key_against_account(&target.dir, normalized_key)?;
                    return Ok(target);
                }
            } else {
                for acct in accounts {
                    if verify_key_against_account(&acct.dir, normalized_key).is_ok() {
                        return Ok(acct);
                    }
                }
            }
        }

        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(POST_CAPTURE_DB_POLL_INTERVAL);
    }

    if wanted_id.is_some() && saw_any_account {
        return Err(CommandError {
            code: "ACCOUNT_NOT_FOUND".into(),
            state: RuntimeReadinessState::EnvUnready,
            message: "未在本地微信数据目录中找到指定的账号目录。".into(),
            recoverable: true,
            next_action: "请重新执行环境检测并确认目标账号选择，或留空以自动匹配登录账号。".into(),
        });
    }

    if saw_any_account {
        return Err(CommandError {
            code: "KEY_VERIFICATION_FAILED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "捕获到的 64 位密钥未能解开本机任何已发现账号的 session.db。".into(),
            recoverable: true,
            next_action: "请确认已选正确的 xwechat_files 目录并重新登录微信后重试。".into(),
        });
    }

    Err(CommandError {
        code: "ENV_UNREADY".into(),
        state: RuntimeReadinessState::EnvUnready,
        message: "已捕获密钥，但在等待期内仍未检测到微信本地账号库（session.db）完成初始化。".into(),
        recoverable: true,
        next_action: "请确认微信登录已完成并指定正确的 xwechat_files 目录后重试。".into(),
    })
}

/// 执行受红/黄/绿安全版本门禁前置保护的一次取钥，验证后加密持久化到 Windows 凭据库。
///
/// 门禁未通过或用户取消时立即返回结构化 [`CommandError`]，绝不调用 `capturer`、绝不接触微信进程；
/// 支持干净机首次登录（尚无 `xwechat_files` 时也可先过门禁并挂钩等待登录）及多账号自动匹配。
///
/// # Errors
///
/// 未检测到微信程序、命中红灯拦截、黄灯未确认或取消、取钥失败、密钥无法解开本地库或写入凭据库失败时返回错误。
pub fn capture_windows_db_key(
    req: &CaptureWindowsKeyRequest,
    store: &dyn CredentialBackend,
    capturer: &dyn DbKeyCapturer,
) -> Result<CaptureWindowsKeyResult, CommandError> {
    capture_windows_db_key_with_account_wait(req, store, capturer, DEFAULT_POST_CAPTURE_DB_WAIT)
}

/// 带可配置首次登录落盘等待时长的 [`capture_windows_db_key`] 实现。
fn capture_windows_db_key_with_account_wait(
    req: &CaptureWindowsKeyRequest,
    store: &dyn CredentialBackend,
    capturer: &dyn DbKeyCapturer,
    account_wait_budget: Duration,
) -> Result<CaptureWindowsKeyResult, CommandError> {
    // 1. 纯磁盘探测微信安装与版本号（不依赖既有 session.db，允许干净机首次登录前取钥）
    let install_override = req
        .install_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let install = discover_windows_wechat_install(install_override.as_deref());
    if !install.installed {
        return Err(CommandError {
            code: "ENV_UNREADY".into(),
            state: RuntimeReadinessState::EnvUnready,
            message: "未检测到本机微信安装程序，无法执行版本体检与一次取钥。".into(),
            recoverable: true,
            next_action: "请先确认已安装微信 4.x，或指定微信安装目录后重试。".into(),
        });
    }

    // 2. 红/黄/绿版本安全门禁优先判定（无 xwechat_files 时红灯拦截与黄灯取消同样准确生效，零接触进程）
    let decision = evaluate_windows_version_gate(install.version.as_deref());
    match decision.level {
        VersionGateLevel::Red => {
            return Err(CommandError {
                code: "VERSION_BLOCKED".into(),
                state: RuntimeReadinessState::VersionGated,
                message: decision.reason,
                recoverable: true,
                next_action: "红灯版本已被强制拦截，请升级至受支持的微信 4.x 版本后再试。".into(),
            });
        }
        VersionGateLevel::Yellow if req.user_cancelled => {
            return Err(CommandError {
                code: "USER_CANCELLED".into(),
                state: RuntimeReadinessState::VersionGated,
                message: "你已取消黄灯版本风险确认，本次未接触任何微信进程并已安全退出。".into(),
                recoverable: true,
                next_action: "确认风险后再重新发起，或直接使用已导入的本地密钥离线打开。".into(),
            });
        }
        VersionGateLevel::Yellow if !req.yellow_risk_acknowledged => {
            return Err(CommandError {
                code: "VERSION_CONFIRMATION_REQUIRED".into(),
                state: RuntimeReadinessState::VersionGated,
                message: decision.reason,
                recoverable: true,
                next_action: "请先显式勾选确认黄灯版本风险后再点击一次取钥，或点击取消安全退出。".into(),
            });
        }
        VersionGateLevel::Green | VersionGateLevel::Yellow => {}
    }

    // 3. 门禁放行后执行一次取钥
    let timeout_secs = req
        .timeout_secs
        .unwrap_or(DEFAULT_CAPTURE_TIMEOUT_SECS)
        .clamp(1, 300);
    let captured_key = capturer.capture(req.pid, Duration::from_secs(timeout_secs))?;
    let normalized_key = captured_key.trim().to_ascii_lowercase();

    // 4. 自动匹配并验通对应的本地账号 session.db（支持多账号自动匹配与首次登录短暂落盘等待）
    let account = match_account_for_captured_key(
        req.data_dir.as_deref(),
        req.account_id.as_deref(),
        &normalized_key,
        store,
        account_wait_budget,
    )?;

    let mut secrets = load_secrets(store, &account.credential_target)
        .ok()
        .flatten()
        .unwrap_or(AccountSecrets {
            version: 1,
            ..Default::default()
        });
    secrets.version = 1;
    secrets.db_key_hex = Some(normalized_key);
    save_secrets(store, &account.credential_target, &secrets)?;

    Ok(CaptureWindowsKeyResult {
        account_id: account.info.account_id,
        account_fingerprint: account.info.account_fingerprint,
        state: RuntimeReadinessState::Ready,
        storage_backend: store.backend_name().into(),
        key_hex_length: 64,
        verified_offline: true,
        wechat_version: decision
            .detected_version
            .unwrap_or_else(|| "unknown".into()),
        version_level: decision.level,
        process_detached: true,
        summary: "一次取钥成功并已加密存入本机凭据库，已解除对微信的临时附加；现在即使退出微信也可 100% 离线只读。".into(),
    })
}

/// 校验并加密保存用户手动提供的 64 位数据库密钥到本机凭据库（绝不保存未验通的错误密钥）。
///
/// # Errors
///
/// 环境未就绪、密钥格式非法、密钥与本地库不匹配或系统凭据库拒绝写入时返回错误。
pub fn save_account_db_key(
    req: &SaveAccountKeyRequest,
    store: &dyn CredentialBackend,
) -> Result<SaveAccountKeyResult, CommandError> {
    let (_data_root, account) =
        resolve_target_account(req.data_dir.as_deref(), req.account_id.as_deref(), store)?;

    let normalized_key = req.db_key_hex.trim().to_ascii_lowercase();
    let _verified_wcdb = verify_key_against_account(&account.dir, &normalized_key)?;

    let mut secrets = load_secrets(store, &account.credential_target)
        .ok()
        .flatten()
        .unwrap_or(AccountSecrets {
            version: 1,
            ..Default::default()
        });
    secrets.version = 1;
    secrets.db_key_hex = Some(normalized_key);
    save_secrets(store, &account.credential_target, &secrets)?;

    Ok(SaveAccountKeyResult {
        account_id: account.info.account_id,
        account_fingerprint: account.info.account_fingerprint,
        state: RuntimeReadinessState::Ready,
        storage_backend: store.backend_name().into(),
        key_hex_length: 64,
        verified_offline: true,
        summary: "64 位数据库密钥已验通并加密保存到本机凭据库，可离线只读访问。".into(),
    })
}

/// 删除指定账号保存在本机凭据库中的密钥记录。
///
/// # Errors
///
/// 未找到账号目录或本机凭据库删除失败时返回错误。
pub fn delete_account_db_key(
    req: &DeleteAccountKeyRequest,
    store: &dyn CredentialBackend,
) -> Result<DeleteAccountKeyResult, CommandError> {
    let (_data_root, account) =
        resolve_target_account(req.data_dir.as_deref(), req.account_id.as_deref(), store)?;
    let deleted = store
        .delete(&account.credential_target)
        .map_err(|err| CommandError {
            code: "CREDENTIAL_STORE_ERROR".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: format!("清除本机凭据库记录失败：{err}"),
            recoverable: true,
            next_action: "请检查本机凭据服务状态后重试。".into(),
        })?;

    Ok(DeleteAccountKeyResult {
        account_id: account.info.account_id,
        deleted,
        storage_backend: store.backend_name().into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
    })
}

/// 纯离线只读打开账号并汇总联系人、会话与朋友圈计数（零进程接触，微信关闭亦可工作）。
///
/// # Errors
///
/// 环境未就绪、缺少密钥或凭据库密钥校验失败时返回结构化错误。
pub fn open_offline_session(
    req: &OfflineAccountRequest,
    store: &dyn CredentialBackend,
) -> Result<OfflineSessionSummary, CommandError> {
    let (_data_root, account) =
        resolve_target_account(req.data_dir.as_deref(), req.account_id.as_deref(), store)?;
    let (wcdb, secrets) = open_account_with_stored_key(&account, store)?;

    let session_count = wcdb
        .sessions()
        .ok()
        .and_then(|v| v.as_array().map(Vec::len))
        .unwrap_or(0);
    let contact_count = if account.info.has_contact_db {
        wcdb.contacts()
            .ok()
            .and_then(|v| v.as_array().map(Vec::len))
            .unwrap_or(0)
    } else {
        0
    };
    let moment_count = if account.info.has_sns_db {
        let wxid_hint = clean_account_dir_name(&account.info.account_id);
        wcdb.sns_export_stats(Some(&wxid_hint))
            .ok()
            .and_then(|v| v.get("total_posts").and_then(serde_json::Value::as_u64))
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0)
    } else {
        0
    };

    Ok(OfflineSessionSummary {
        account_id: account.info.account_id,
        account_fingerprint: account.info.account_fingerprint,
        state: RuntimeReadinessState::Ready,
        read_only_mode: true,
        offline_verified: true,
        process_touched: false,
        storage_backend: store.backend_name().into(),
        contact_count,
        session_count,
        moment_count,
        has_image_keys: secrets.image_xor_key.is_some() && secrets.image_aes_key.is_some(),
    })
}

/// 纯离线只读列出联系人列表（走按页内存只读 `cipher_vfs`）。
///
/// # Errors
///
/// 环境未就绪、密钥无效或读取 `contact.db` 失败时返回结构化错误。
pub fn list_contacts(
    req: &ListContactsRequest,
    store: &dyn CredentialBackend,
) -> Result<Vec<ContactSummary>, CommandError> {
    let (_data_root, account) =
        resolve_target_account(req.data_dir.as_deref(), req.account_id.as_deref(), store)?;
    let (wcdb, _secrets) = open_account_with_stored_key(&account, store)?;
    if !account.info.has_contact_db {
        return Ok(Vec::new());
    }
    let raw = wcdb.contacts().map_err(|err| CommandError {
        code: "OFFLINE_READ_FAILED".into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
        message: format!("离线读取联系人数据库失败：{err}"),
        recoverable: true,
        next_action: "请确认本地 contact.db 未损坏且密钥正确。".into(),
    })?;

    let keyword = req
        .keyword
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let limit = req.limit.unwrap_or(100).clamp(1, MAX_LIST_LIMIT);

    let mut out = Vec::new();
    for row in raw.as_array().into_iter().flatten() {
        let username = row
            .get("username")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if username.is_empty() {
            continue;
        }
        let remark = row
            .get("remark")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let nick_name = row
            .get("nick_name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let alias = row
            .get("alias")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let local_type = row
            .get("local_type")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let display_name = [&remark, &nick_name, &alias, &username]
            .into_iter()
            .find(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| username.clone());
        if let Some(kw) = &keyword {
            let matched = display_name.to_ascii_lowercase().contains(kw)
                || nick_name.to_ascii_lowercase().contains(kw)
                || remark.to_ascii_lowercase().contains(kw)
                || alias.to_ascii_lowercase().contains(kw)
                || username.to_ascii_lowercase().contains(kw);
            if !matched {
                continue;
            }
        }
        let is_group = username.ends_with("@chatroom");
        out.push(ContactSummary {
            username,
            display_name,
            nick_name,
            remark,
            alias,
            local_type,
            is_group,
        });
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

/// 纯离线只读列出会话列表（最新的在前）。
///
/// # Errors
///
/// 环境未就绪、密钥无效或读取 `session.db` 失败时返回结构化错误。
pub fn list_sessions(
    req: &ListSessionsRequest,
    store: &dyn CredentialBackend,
) -> Result<Vec<ChatSessionSummary>, CommandError> {
    let (_data_root, account) =
        resolve_target_account(req.data_dir.as_deref(), req.account_id.as_deref(), store)?;
    let (wcdb, _secrets) = open_account_with_stored_key(&account, store)?;

    let raw = wcdb.sessions().map_err(|err| CommandError {
        code: "OFFLINE_READ_FAILED".into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
        message: format!("离线读取会话列表失败：{err}"),
        recoverable: true,
        next_action: "请确认本地 session.db 未损坏且密钥有效。".into(),
    })?;
    let limit = req.limit.unwrap_or(50).clamp(1, MAX_LIST_LIMIT);
    let rows: Vec<&serde_json::Value> = raw
        .as_array()
        .into_iter()
        .flatten()
        .take(limit)
        .collect();
    let usernames: Vec<String> = rows
        .iter()
        .filter_map(|r| r.get("username").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect();
    let names_map = load_display_name_map(&wcdb, &usernames);

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let username = row
            .get("username")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        if username.is_empty() {
            continue;
        }
        let display_name = names_map
            .get(&username)
            .cloned()
            .unwrap_or_else(|| username.clone());
        let summary = row
            .get("summary")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let last_timestamp = row
            .get("last_timestamp")
            .or_else(|| row.get("sort_timestamp"))
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let unread_count = row
            .get("unread_count")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let last_msg_type = row
            .get("last_msg_type")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        out.push(ChatSessionSummary {
            username,
            display_name,
            summary,
            last_timestamp,
            unread_count,
            last_msg_type,
        });
    }
    Ok(out)
}

/// 纯离线只读分页查询指定会话的聊天消息。
///
/// # Errors
///
/// 参数无效、环境未就绪、密钥无效或读取消息分片失败时返回结构化错误。
pub fn list_messages(
    req: &ListMessagesRequest,
    store: &dyn CredentialBackend,
) -> Result<Vec<ChatMessageItem>, CommandError> {
    let session_id = req.session_id.trim();
    if session_id.is_empty() {
        return Err(CommandError {
            code: "INVALID_ARGUMENTS".into(),
            state: RuntimeReadinessState::Ready,
            message: "会话标识 sessionId 不能为空。".into(),
            recoverable: true,
            next_action: "请传入有效的会话用户名。".into(),
        });
    }

    let (_data_root, account) =
        resolve_target_account(req.data_dir.as_deref(), req.account_id.as_deref(), store)?;
    let (wcdb, _secrets) = open_account_with_stored_key(&account, store)?;

    let limit = i32::try_from(req.limit.unwrap_or(50).clamp(1, MAX_LIST_LIMIT)).unwrap_or(50);
    let offset = i32::try_from(req.offset.unwrap_or(0)).unwrap_or(0);

    let rows = wcdb
        .messages(session_id, limit, offset)
        .map_err(|err| CommandError {
            code: "OFFLINE_READ_FAILED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: format!("离线读取会话消息失败：{err}"),
            recoverable: true,
            next_action: "请确认本地消息库可只读访问且密钥正确。".into(),
        })?;
    let my_wxid = clean_account_dir_name(&account.info.account_id);
    let mapped = map_msg_rows(rows, session_id, &my_wxid);

    let senders: Vec<String> = mapped
        .iter()
        .filter_map(|m| m.sender_username.clone())
        .collect();
    let names_map = load_display_name_map(&wcdb, &senders);

    let items = mapped
        .into_iter()
        .map(|m| {
            let is_send = m.is_send == Some(1);
            let sender_username = m.sender_username.unwrap_or_else(|| {
                if is_send {
                    my_wxid.clone()
                } else {
                    session_id.to_string()
                }
            });
            let sender_name = if is_send {
                "我".to_string()
            } else {
                names_map
                    .get(&sender_username)
                    .cloned()
                    .unwrap_or_else(|| sender_username.clone())
            };
            ChatMessageItem {
                local_id: m.local_id,
                server_id: m.server_id.to_string(),
                create_time: m.create_time,
                local_type: m.local_type,
                is_send,
                sender_username,
                sender_name,
                parsed_content: m.parsed_content,
                image_md5: m.image_md5,
                image_dat_name: m.image_dat_name,
            }
        })
        .collect();
    Ok(items)
}

/// 纯离线只读分页读取朋友圈时间线。
///
/// # Errors
///
/// 环境未就绪、密钥无效或读取 `sns.db` 失败时返回结构化错误。
pub fn list_moments(
    req: &ListMomentsRequest,
    store: &dyn CredentialBackend,
) -> Result<MomentsPage, CommandError> {
    let (_data_root, account) =
        resolve_target_account(req.data_dir.as_deref(), req.account_id.as_deref(), store)?;
    let (wcdb, _secrets) = open_account_with_stored_key(&account, store)?;
    if !account.info.has_sns_db {
        return Ok(MomentsPage {
            total_returned: 0,
            posts: Vec::new(),
            offline_only: true,
            process_touched: false,
        });
    }

    let limit = i32::try_from(req.limit.unwrap_or(50).clamp(1, MAX_LIST_LIMIT)).unwrap_or(50);
    let offset = i32::try_from(req.offset.unwrap_or(0)).unwrap_or(0);
    let raw_posts = wcdb
        .sns_timeline(
            limit,
            offset,
            &req.usernames,
            req.keyword.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            0,
            0,
        )
        .map_err(|err| CommandError {
            code: "OFFLINE_READ_FAILED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: format!("离线读取朋友圈数据库失败：{err}"),
            recoverable: true,
            next_action: "请确认本地 sns.db 未损坏且密钥有效。".into(),
        })?;

    let authors: Vec<String> = raw_posts.iter().map(|p| p.username.clone()).collect();
    let names_map = load_display_name_map(&wcdb, &authors);
    let avatars_map = load_avatar_map(&wcdb, &authors);

    let posts: Vec<SnsPost> = raw_posts
        .into_iter()
        .map(|post| {
            let contact = CachedContact {
                display_name: names_map.get(&post.username).cloned(),
                avatar_url: avatars_map.get(&post.username).cloned(),
            };
            enrich_post(post, Some(&contact))
        })
        .collect();

    Ok(MomentsPage {
        total_returned: posts.len(),
        posts,
        offline_only: true,
        process_touched: false,
    })
}

/// 纯硬盘推导图片 XOR + AES 密钥并加密存入本机凭据库（零进程接触、零注入）。
///
/// # Errors
///
/// 找不到账号或 `kvcomm` 缓存目录、缺少 V2 样本缩略图、推导校验失败或凭据库写入失败时返回错误。
pub fn derive_account_image_keys(
    req: &DeriveImageKeysRequest,
    store: &dyn CredentialBackend,
) -> Result<DeriveImageKeysResult, CommandError> {
    let (_data_root, account) =
        resolve_target_account(req.data_dir.as_deref(), req.account_id.as_deref(), store)?;

    let dirs = resolve_kvcomm_dirs(req.kvcomm_dirs.as_deref());
    if dirs.is_empty() {
        return Err(CommandError {
            code: "IMAGE_KEY_KVCOMM_MISSING".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "未找到可用的微信 kvcomm 缓存目录，无法纯硬盘推导图片密钥。".into(),
            recoverable: true,
            next_action: "请确认已登录过微信 4.x 并查看过聊天图片，或手动指定 kvcomm 目录。".into(),
        });
    }

    let budget = req.scan_budget.unwrap_or(DEFAULT_SCAN_BUDGET).max(1);
    let derived = acquire_image_keys(&dirs, &account.dir, req.wxid.as_deref(), budget).map_err(
        |err| CommandError {
            code: err.code.to_ascii_uppercase(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: format!("纯硬盘图片密钥推导失败：{}", err.message),
            recoverable: true,
            next_action: "请确认所选账号目录下存在 V2 聊天缩略图（_t.dat）以及对应的 kvcomm 缓存文件。".into(),
        },
    )?;

    let mut secrets = load_secrets(store, &account.credential_target)
        .ok()
        .flatten()
        .unwrap_or(AccountSecrets {
            version: 1,
            ..Default::default()
        });
    secrets.version = 1;
    secrets.image_xor_key = derived.image_xor_key;
    secrets.image_aes_key = derived.image_aes_key;
    save_secrets(store, &account.credential_target, &secrets)?;

    Ok(DeriveImageKeysResult {
        account_id: account.info.account_id,
        verified: derived.verified,
        xor_verified: derived.xor_verified,
        verification: derived.verification,
        sources_count: derived.sources.len(),
        storage_backend: store.backend_name().into(),
        stored_in_vault: true,
        process_touched: false,
    })
}

/// 纯内存只读解密账号目录内的单个 `.dat` 图片文件（绝不修改原文件、拦截目录越界）。
///
/// # Errors
///
/// 路径越界、文件不存在、缺少图片密钥、密钥不匹配或解密失败时返回结构化错误。
pub fn decrypt_account_image(
    req: &DecryptImageRequest,
    store: &dyn CredentialBackend,
) -> Result<DecryptImageResult, CommandError> {
    let raw_image_path = req.image_path.trim();
    if raw_image_path.is_empty() {
        return Err(CommandError {
            code: "INVALID_ARGUMENTS".into(),
            state: RuntimeReadinessState::Ready,
            message: "图片路径 imagePath 不能为空。".into(),
            recoverable: true,
            next_action: "请传入位于所选账号目录内的 .dat 图片路径。".into(),
        });
    }

    let (_data_root, account) =
        resolve_target_account(req.data_dir.as_deref(), req.account_id.as_deref(), store)?;

    let canonical_account = std::fs::canonicalize(&account.dir).map_err(|_| CommandError {
        code: "ENV_UNREADY".into(),
        state: RuntimeReadinessState::EnvUnready,
        message: "无法解析本地账号目录路径。".into(),
        recoverable: true,
        next_action: "请检查本地微信数据目录可读性。".into(),
    })?;

    let candidate_path = {
        let p = PathBuf::from(raw_image_path);
        if p.is_absolute() {
            p
        } else {
            canonical_account.join(p)
        }
    };
    let canonical_image = std::fs::canonicalize(&candidate_path).map_err(|_| CommandError {
        code: "IMAGE_NOT_FOUND".into(),
        state: RuntimeReadinessState::Ready,
        message: "指定的 .dat 图片文件不存在或无法读取。".into(),
        recoverable: true,
        next_action: "请确认图片缓存文件存在于所选账号目录中。".into(),
    })?;

    if !canonical_image.starts_with(&canonical_account) || !canonical_image.is_file() {
        return Err(CommandError {
            code: "INVALID_ARGUMENTS".into(),
            state: RuntimeReadinessState::Ready,
            message: "为保护本机隐私，仅允许解密所选微信账号目录内部的图片缓存文件。".into(),
            recoverable: true,
            next_action: "请选择账号目录内的 .dat 缓存文件。".into(),
        });
    }

    let mut secrets = load_secrets(store, &account.credential_target)?
        .unwrap_or(AccountSecrets {
            version: 1,
            ..Default::default()
        });
    if (secrets.image_xor_key.is_none() || secrets.image_aes_key.is_none()) && req.auto_derive {
        let _ = derive_account_image_keys(
            &DeriveImageKeysRequest {
                data_dir: req.data_dir.clone(),
                account_id: Some(account.info.account_id.clone()),
                wxid: None,
                kvcomm_dirs: req.kvcomm_dirs.clone(),
                scan_budget: None,
            },
            store,
        )?;
        secrets = load_secrets(store, &account.credential_target)?.unwrap_or_default();
    }

    let xor_key = secrets.image_xor_key.ok_or_else(|| CommandError {
        code: "IMAGE_KEY_MISSING".into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
        message: "尚未推导并缓存该账号的图片密钥。".into(),
        recoverable: true,
        next_action: "请先执行「纯硬盘图片密钥推导」后再解密图片。".into(),
    })?;
    let aes_key = secrets
        .image_aes_key
        .as_deref()
        .and_then(parse_aes_key);

    let decoded = decrypt_file(&canonical_image, xor_key, aes_key.as_ref()).map_err(|err| {
        CommandError {
            code: "IMAGE_DECRYPT_FAILED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: format!("图片解密失败（密钥不匹配或缓存文件不完整）：{err}"),
            recoverable: true,
            next_action: "请重新执行纯硬盘图片密钥推导后重试。".into(),
        }
    })?;

    let was_wxgf = decoded.is_wxgf;
    let (final_bytes, final_ext) = if was_wxgf {
        let (unwrapped, err) = unwrap_wxgf(decoded.data);
        if let Some(reason) = err {
            return Err(CommandError {
                code: "IMAGE_WXGF_UNSUPPORTED".into(),
                state: RuntimeReadinessState::Ready,
                message: format!("WXGF 图像暂无法解包为 JPEG：{reason}"),
                recoverable: true,
                next_action: "可跳过此张特殊编码图片继续浏览其余资产。".into(),
            });
        }
        let ext = ImageFormat::of(&unwrapped)
            .map_or(".jpg", ImageFormat::extension)
            .to_string();
        (unwrapped, ext)
    } else {
        (decoded.data, decoded.ext)
    };

    let verified_magic = ImageFormat::of(&final_bytes).is_some();
    if !verified_magic {
        return Err(CommandError {
            code: "IMAGE_DECRYPT_FAILED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "解密结果未匹配有效图片文件头（可能是图片密钥与该文件不对应）。".into(),
            recoverable: true,
            next_action: "请重新推导纯硬盘图片密钥后重试。".into(),
        });
    }

    let mime_type = mime_from_extension(&final_ext)
        .unwrap_or("application/octet-stream")
        .to_string();
    let digest = Sha256::digest(&final_bytes);
    let mut sha256_hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut sha256_hex, "{b:02x}");
    }

    let preview_data_url =
        if req.include_preview_data_url && final_bytes.len() <= MAX_PREVIEW_BYTES {
            Some(format!("data:{mime_type};base64,{}", encode_base64(&final_bytes)))
        } else {
            None
        };

    Ok(DecryptImageResult {
        ext: final_ext,
        mime_type,
        byte_length: final_bytes.len(),
        was_wxgf,
        verified_magic,
        sha256_hex,
        preview_data_url,
        process_touched: false,
        source_untouched: true,
    })
}

fn load_display_name_map(wcdb: &Wcdb, usernames: &[String]) -> HashMap<String, String> {
    if usernames.is_empty() {
        return HashMap::new();
    }
    wcdb.display_names(usernames)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .map(|map| {
            map.into_iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn load_avatar_map(wcdb: &Wcdb, usernames: &[String]) -> HashMap<String, String> {
    if usernames.is_empty() {
        return HashMap::new();
    }
    wcdb.avatar_urls(usernames)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .map(|map| {
            map.into_iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// 标准 RFC 4648 Base64 编码器（零外部依赖）。
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use xpa_native::credential_store::MemoryCredentialStore;
    use xpa_native::fixture::{ContactSpec, Fixture, MsgSpec, SessionSpec, SnsPostSpec, TestDir};

    use super::*;
    use crate::keys::derive_image_keys;
    use crate::state::{classify_windows_wechat_version_with_policy, VersionGatePolicy, VersionRange};

    struct CountingCapturer {
        calls: AtomicUsize,
        outcome: Result<String, CommandError>,
    }

    impl CountingCapturer {
        fn ok(key: &str) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                outcome: Ok(key.to_string()),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl DbKeyCapturer for CountingCapturer {
        fn capture(&self, _pid: Option<u32>, _timeout: Duration) -> Result<String, CommandError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.outcome.clone()
        }
    }

    fn create_synthetic_install_dir(version_subdir: &str, binary_name: &str) -> TestDir {
        let dir = TestDir::new("xpa-install");
        std::fs::create_dir_all(dir.join(version_subdir)).unwrap();
        std::fs::write(dir.join(version_subdir).join(binary_name), b"synthetic-bin").unwrap();
        dir
    }

    fn build_valid_jpeg_bytes() -> Vec<u8> {
        let mut out = Vec::new();
        let encoder = jpeg_encoder::Encoder::new(&mut out, 85);
        let pixels = vec![128u8; 4 * 4 * 3];
        encoder
            .encode(&pixels, 4, 4, jpeg_encoder::ColorType::Rgb)
            .unwrap();
        out
    }

    fn encrypt_v2_dat(jpeg: &[u8], code: u32, wxid: &str) -> Vec<u8> {
        let (xor_key, aes_hex) = derive_image_keys(u64::from(code), wxid);
        let aes_key = parse_aes_key(&aes_hex).unwrap();
        let aes_plain_len = jpeg.len().min(64);
        let pad_len = 16 - (aes_plain_len % 16);
        let mut padded = jpeg[..aes_plain_len].to_vec();
        #[expect(clippy::cast_possible_truncation, reason = "pad_len 范围在 1..=16")]
        padded.extend(std::iter::repeat_n(pad_len as u8, pad_len));

        let cipher = aes::Aes128::new((&aes_key).into());
        let mut aes_cipher = Vec::with_capacity(padded.len());
        for chunk in padded.as_chunks::<16>().0 {
            let mut block = aes::cipher::Array::from(*chunk);
            cipher.encrypt_block(&mut block);
            aes_cipher.extend_from_slice(&block);
        }

        let rest = &jpeg[aes_plain_len..];
        let xor_len = rest.len().min(16);
        let middle = &rest[..rest.len() - xor_len];
        let tail_xored: Vec<u8> = rest[rest.len() - xor_len..]
            .iter()
            .map(|b| b ^ xor_key)
            .collect();

        let mut dat = vec![0x07, 0x08, 0x56, 0x32, 0x08, 0x07];
        dat.extend_from_slice(&i32::try_from(aes_plain_len).unwrap().to_le_bytes());
        dat.extend_from_slice(&i32::try_from(xor_len).unwrap().to_le_bytes());
        dat.push(1);
        dat.extend_from_slice(&aes_cipher);
        dat.extend_from_slice(middle);
        dat.extend_from_slice(&tail_xored);
        dat
    }

    fn build_full_fixture() -> (TestDir, Fixture, TestDir, PathBuf) {
        let root = TestDir::new("xpa-win-access-fixture");
        let fx = Fixture::new(&root, "wxid_test_a1b2");
        fx.session_db(&[SessionSpec {
            username: "wxid_alice",
            summary: "离线只读测试消息",
            last_timestamp: 1_700_000_200,
            unread: 0,
            last_msg_type: 1,
        }]);
        fx.contact_db(
            &[
                ContactSpec {
                    remark: "好友小爱",
                    ..ContactSpec::new("wxid_alice", 1, "Alice")
                },
                ContactSpec::new("wxid_bob", 1, "Bob"),
            ],
            &[],
        );
        fx.message_shard(
            0,
            &[(
                "wxid_alice",
                vec![
                    MsgSpec::text(1, "wxid_alice", 1_700_000_100, "你好，这是一条离线只读测试消息"),
                    MsgSpec::text(2, "wxid_test", 1_700_000_200, "收到，微信关掉后也能离线读取"),
                ],
            )],
        );
        fx.sns_db(&[SnsPostSpec {
            tid: 900_001,
            user: "wxid_alice",
            create_time: 1_700_000_300,
            desc: "离线朋友圈九宫格测试动态",
            kind: 1,
            media: 1,
            likes: &[("wxid_bob", "Bob")],
            extra: "",
        }]);

        // 构造纯硬盘 kvcomm + V2 缩略图样本
        let code = 20_261_130_u32;
        let jpeg = build_valid_jpeg_bytes();
        let dat_bytes = encrypt_v2_dat(&jpeg, code, "wxid_test_a1b2");
        let img_rel = PathBuf::from("msg/attach/sample_t.dat");
        let img_abs = fx.account_dir.join(&img_rel);
        std::fs::create_dir_all(img_abs.parent().unwrap()).unwrap();
        std::fs::write(&img_abs, &dat_bytes).unwrap();

        let kvcomm = TestDir::new("xpa-kvcomm");
        std::fs::write(kvcomm.join(format!("key_{code}_1.statistic")), b"").unwrap();

        (root, fx, kvcomm, img_rel)
    }

    #[test]
    fn policy_supports_known_high_risk_red_override() {
        const CUSTOM_POLICY: VersionGatePolicy = VersionGatePolicy {
            green_ranges: &[VersionRange {
                min: (4, 0, 0, 0),
                max: (4, 0, 99, 99),
            }],
            known_high_risk_ranges: &[VersionRange {
                min: (4, 1, 9, 0),
                max: (4, 1, 9, 99),
            }],
            green_policy_summary: "test",
        };
        assert_eq!(
            classify_windows_wechat_version_with_policy("4.0.3.22", &CUSTOM_POLICY),
            VersionGateLevel::Green
        );
        assert_eq!(
            classify_windows_wechat_version_with_policy("4.1.5.0", &CUSTOM_POLICY),
            VersionGateLevel::Yellow
        );
        assert_eq!(
            classify_windows_wechat_version_with_policy("4.1.9.10", &CUSTOM_POLICY),
            VersionGateLevel::Red
        );
    }

    #[test]
    fn gates_red_and_yellow_before_touching_capturer() {
        let (_root, fx, _kv, _img) = build_full_fixture();
        let store = MemoryCredentialStore::new();
        let data_dir = fx.root.to_string_lossy().to_string();

        // 1. 红灯（3.9.12.15）强制拦截且绝不调用 capturer
        let red_dir = create_synthetic_install_dir("[3.9.12.15]", "WeChatWin.dll");
        let key_hex = fx.key_hex();
        let capturer = CountingCapturer::ok(&key_hex);
        let red_err = capture_windows_db_key(
            &CaptureWindowsKeyRequest {
                install_dir: Some(red_dir.to_string_lossy().to_string()),
                data_dir: Some(data_dir.clone()),
                yellow_risk_acknowledged: true,
                ..Default::default()
            },
            &store,
            &capturer,
        )
        .unwrap_err();
        assert_eq!(red_err.code, "VERSION_BLOCKED");
        assert_eq!(red_err.state, RuntimeReadinessState::VersionGated);
        assert_eq!(capturer.calls(), 0);

        // 2. 黄灯（4.1.5.0）未确认 -> VERSION_CONFIRMATION_REQUIRED，绝不调用 capturer
        let yellow_dir = create_synthetic_install_dir("4.1.5.0", "Weixin.dll");
        let yellow_unacked = capture_windows_db_key(
            &CaptureWindowsKeyRequest {
                install_dir: Some(yellow_dir.to_string_lossy().to_string()),
                data_dir: Some(data_dir.clone()),
                yellow_risk_acknowledged: false,
                ..Default::default()
            },
            &store,
            &capturer,
        )
        .unwrap_err();
        assert_eq!(yellow_unacked.code, "VERSION_CONFIRMATION_REQUIRED");
        assert_eq!(yellow_unacked.state, RuntimeReadinessState::VersionGated);
        assert_eq!(capturer.calls(), 0);

        // 3. 黄灯用户取消 -> USER_CANCELLED，绝不调用 capturer
        let yellow_cancelled = capture_windows_db_key(
            &CaptureWindowsKeyRequest {
                install_dir: Some(yellow_dir.to_string_lossy().to_string()),
                data_dir: Some(data_dir.clone()),
                user_cancelled: true,
                ..Default::default()
            },
            &store,
            &capturer,
        )
        .unwrap_err();
        assert_eq!(yellow_cancelled.code, "USER_CANCELLED");
        assert_eq!(yellow_cancelled.state, RuntimeReadinessState::VersionGated);
        assert_eq!(capturer.calls(), 0);

        // 4. 黄灯用户显式确认 -> 放行一次取钥并落入凭据库
        let yellow_ok = capture_windows_db_key(
            &CaptureWindowsKeyRequest {
                install_dir: Some(yellow_dir.to_string_lossy().to_string()),
                data_dir: Some(data_dir),
                yellow_risk_acknowledged: true,
                ..Default::default()
            },
            &store,
            &capturer,
        )
        .unwrap();
        assert_eq!(capturer.calls(), 1);
        assert_eq!(yellow_ok.state, RuntimeReadinessState::Ready);
        assert_eq!(yellow_ok.version_level, VersionGateLevel::Yellow);
        assert!(yellow_ok.verified_offline);
        assert!(yellow_ok.process_detached);
    }

    #[test]
    fn full_offline_readonly_pipeline_and_pure_disk_image_decryption() {
        let (_root, fx, kvcomm, img_rel) = build_full_fixture();
        let green_dir = create_synthetic_install_dir("4.0.3.22", "Weixin.dll");
        let store = MemoryCredentialStore::new();
        let data_dir = fx.root.to_string_lossy().to_string();
        let install_dir = green_dir.to_string_lossy().to_string();

        // 1. 无密钥时为 key_missing_or_invalid
        let probe_no_key = probe_windows_environment(
            &WindowsEnvironmentProbeRequest {
                install_dir: Some(install_dir.clone()),
                data_dir: Some(data_dir.clone()),
                kvcomm_dirs: Some(vec![kvcomm.to_string_lossy().to_string()]),
                ..Default::default()
            },
            &store,
        );
        assert_eq!(probe_no_key.state, RuntimeReadinessState::KeyMissingOrInvalid);
        assert!(!probe_no_key.process_touched);
        assert_eq!(probe_no_key.version_gate.level, VersionGateLevel::Green);

        // 2. 手动写入错误密钥必须被校验拦截
        let bad_key = "ff".repeat(32);
        let bad_err = save_account_db_key(
            &SaveAccountKeyRequest {
                data_dir: Some(data_dir.clone()),
                account_id: None,
                db_key_hex: bad_key.clone(),
            },
            &store,
        )
        .unwrap_err();
        assert_eq!(bad_err.code, "KEY_VERIFICATION_FAILED");
        assert_eq!(bad_err.state, RuntimeReadinessState::KeyMissingOrInvalid);
        assert!(!bad_err.message.contains(&bad_key));

        // 3. 一次取钥并加密写入凭据库
        let key_hex = fx.key_hex();
        let capturer = CountingCapturer::ok(&key_hex);
        let cap = capture_windows_db_key(
            &CaptureWindowsKeyRequest {
                install_dir: Some(install_dir),
                data_dir: Some(data_dir.clone()),
                ..Default::default()
            },
            &store,
            &capturer,
        )
        .unwrap();
        assert_eq!(cap.state, RuntimeReadinessState::Ready);

        // 4. 纯离线只读查询联系人 / 会话 / 消息 / 朋友圈
        let summary = open_offline_session(
            &OfflineAccountRequest {
                data_dir: Some(data_dir.clone()),
                account_id: None,
            },
            &store,
        )
        .unwrap();
        assert_eq!(summary.state, RuntimeReadinessState::Ready);
        assert!(summary.offline_verified);
        assert!(!summary.process_touched);
        assert_eq!(summary.contact_count, 2);
        assert_eq!(summary.session_count, 1);
        assert_eq!(summary.moment_count, 1);

        let contacts = list_contacts(
            &ListContactsRequest {
                data_dir: Some(data_dir.clone()),
                ..Default::default()
            },
            &store,
        )
        .unwrap();
        assert_eq!(contacts.len(), 2);
        assert!(contacts.iter().any(|c| c.display_name == "好友小爱"));

        let sessions = list_sessions(
            &ListSessionsRequest {
                data_dir: Some(data_dir.clone()),
                ..Default::default()
            },
            &store,
        )
        .unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].display_name, "好友小爱");

        let msgs = list_messages(
            &ListMessagesRequest {
                data_dir: Some(data_dir.clone()),
                session_id: "wxid_alice".into(),
                ..Default::default()
            },
            &store,
        )
        .unwrap();
        assert_eq!(msgs.len(), 2);
        assert!(msgs
            .iter()
            .any(|m| m.parsed_content.contains("离线只读测试消息")));

        let moments = list_moments(
            &ListMomentsRequest {
                data_dir: Some(data_dir.clone()),
                ..Default::default()
            },
            &store,
        )
        .unwrap();
        assert_eq!(moments.total_returned, 1);
        assert!(moments.offline_only);
        assert!(!moments.process_touched);
        assert_eq!(moments.posts[0].content_desc, "离线朋友圈九宫格测试动态");

        // 5. 纯硬盘图片密钥推导与纯内存解密
        let img_abs = fx.account_dir.join(&img_rel);
        let original_dat = std::fs::read(&img_abs).unwrap();

        let derived = derive_account_image_keys(
            &DeriveImageKeysRequest {
                data_dir: Some(data_dir.clone()),
                kvcomm_dirs: Some(vec![kvcomm.to_string_lossy().to_string()]),
                ..Default::default()
            },
            &store,
        )
        .unwrap();
        assert!(derived.verified);
        assert!(derived.xor_verified);
        assert!(derived.stored_in_vault);
        assert!(!derived.process_touched);

        let decrypted = decrypt_account_image(
            &DecryptImageRequest {
                data_dir: Some(data_dir.clone()),
                image_path: img_rel.to_string_lossy().to_string(),
                include_preview_data_url: true,
                ..Default::default()
            },
            &store,
        )
        .unwrap();
        assert_eq!(decrypted.ext, ".jpg");
        assert_eq!(decrypted.mime_type, "image/jpeg");
        assert!(decrypted.verified_magic);
        assert!(!decrypted.process_touched);
        assert!(decrypted.source_untouched);
        assert!(decrypted
            .preview_data_url
            .as_deref()
            .is_some_and(|u| u.starts_with("data:image/jpeg;base64,")));
        // 确认微信原始 .dat 文件一字节未改
        assert_eq!(std::fs::read(&img_abs).unwrap(), original_dat);

        // 6. 目录越界访问必须被拦截
        let outside = TestDir::new("xpa-outside");
        let outside_file = outside.join("secret.dat");
        std::fs::write(&outside_file, b"nope").unwrap();
        let traversal_err = decrypt_account_image(
            &DecryptImageRequest {
                data_dir: Some(data_dir),
                image_path: outside_file.to_string_lossy().to_string(),
                ..Default::default()
            },
            &store,
        )
        .unwrap_err();
        assert_eq!(traversal_err.code, "INVALID_ARGUMENTS");
    }

    #[test]
    fn base64_encoder_matches_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn selects_capturable_weixin_pid_skipping_non_loaded_children() {
        let picked = select_capturable_weixin_pid(&[1200, 4800, 5200], |pid| {
            if pid == 4800 {
                Ok(())
            } else {
                Err("Weixin.dll is not loaded yet".into())
            }
        })
        .unwrap();
        assert_eq!(picked, 4800);

        let err_empty = select_capturable_weixin_pid(&[], |_| Ok(())).unwrap_err();
        assert_eq!(err_empty.code, "WECHAT_PROCESS_NOT_RUNNING");

        let err_not_ready =
            select_capturable_weixin_pid(&[1200], |_| Err("Weixin.dll is not loaded yet".into()))
                .unwrap_err();
        assert_eq!(err_not_ready.code, "WECHAT_NOT_READY");

        let err_denied =
            select_capturable_weixin_pid(&[1200], |_| Err("ACCESS_DENIED: denied".into()))
                .unwrap_err();
        assert_eq!(err_denied.code, "CAPTURE_ACCESS_DENIED");
    }

    #[test]
    fn b4_gates_without_data_dir_matches_second_account_and_handles_first_login_creation() {
        let store = MemoryCredentialStore::new();
        let empty_data = TestDir::new("xpa-empty-data");
        let red_dir = create_synthetic_install_dir("[3.9.12.15]", "WeChatWin.dll");
        let yellow_dir = create_synthetic_install_dir("4.1.9.57", "Weixin.dll");

        // 1. 尚无 xwechat_files 时，红灯仍报 VERSION_BLOCKED（而非 ENV_UNREADY），0 次调用取钥器
        let capturer_unused = CountingCapturer::ok("0123456789abcdef".repeat(4).as_str());
        let red_err = capture_windows_db_key_with_account_wait(
            &CaptureWindowsKeyRequest {
                install_dir: Some(red_dir.to_string_lossy().to_string()),
                data_dir: Some(empty_data.to_string_lossy().to_string()),
                yellow_risk_acknowledged: true,
                ..Default::default()
            },
            &store,
            &capturer_unused,
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(red_err.code, "VERSION_BLOCKED");
        assert_eq!(red_err.state, RuntimeReadinessState::VersionGated);
        assert_eq!(capturer_unused.calls(), 0);

        // 2. 尚无 xwechat_files 时，黄灯取消仍报 USER_CANCELLED（而非 ENV_UNREADY），0 次调用取钥器
        let cancel_err = capture_windows_db_key_with_account_wait(
            &CaptureWindowsKeyRequest {
                install_dir: Some(yellow_dir.to_string_lossy().to_string()),
                data_dir: Some(empty_data.to_string_lossy().to_string()),
                user_cancelled: true,
                ..Default::default()
            },
            &store,
            &capturer_unused,
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(cancel_err.code, "USER_CANCELLED");
        assert_eq!(cancel_err.state, RuntimeReadinessState::VersionGated);
        assert_eq!(capturer_unused.calls(), 0);

        // 3. 多账号场景：字母序第 1 个账号用假密钥（无法被捕获密钥解开），第 2 个账号可被捕获密钥解开 → 自动匹配第 2 个账号
        let multi_root = TestDir::new("xpa-multi-acct");
        let fx_second = Fixture::new(&multi_root, "wxid_bob_2222");
        fx_second.session_db(&[SessionSpec {
            username: "wxid_alice",
            summary: "第二账号会话",
            last_timestamp: 1_700_000_500,
            unread: 0,
            last_msg_type: 1,
        }]);
        // 在字母序更靠前的位置放置另一个账号的占位加密 session.db（随机/不同密文，不能用 fx_second 的密钥打开）
        let first_session = multi_root
            .join("wxid_alice_1111")
            .join("db_storage")
            .join("session")
            .join("session.db");
        std::fs::create_dir_all(first_session.parent().unwrap()).unwrap();
        std::fs::write(&first_session, vec![0xa5u8; 4096]).unwrap();

        let multi_capturer = CountingCapturer::ok(&fx_second.key_hex());
        let matched = capture_windows_db_key_with_account_wait(
            &CaptureWindowsKeyRequest {
                install_dir: Some(yellow_dir.to_string_lossy().to_string()),
                data_dir: Some(multi_root.to_string_lossy().to_string()),
                yellow_risk_acknowledged: true,
                ..Default::default()
            },
            &store,
            &multi_capturer,
            Duration::from_millis(500),
        )
        .unwrap();
        assert_eq!(matched.account_id, "wxid_bob_2222");
        assert_eq!(matched.state, RuntimeReadinessState::Ready);

        // 4. B5 离线重启：黄灯 4.1.9.57 已存有效密钥后，不传 yellow_risk_acknowledged（模拟重启应用）仍返回 Ready 且保留 yellow 提示
        let probe_after_restart = probe_windows_environment(
            &WindowsEnvironmentProbeRequest {
                install_dir: Some(yellow_dir.to_string_lossy().to_string()),
                data_dir: Some(multi_root.to_string_lossy().to_string()),
                account_id: Some("wxid_bob_2222".into()),
                yellow_risk_acknowledged: false,
                ..Default::default()
            },
            &store,
        );
        assert_eq!(probe_after_restart.state, RuntimeReadinessState::Ready);
        assert_eq!(
            probe_after_restart.version_gate.level,
            VersionGateLevel::Yellow
        );
        assert!(!probe_after_restart.process_touched);

        // 5. 干净机首次登录：调用取钥时 data_dir 尚为空，在捕获得到密钥后微信才异步写入 session.db → 自动等齐并入库
        struct FirstLoginCapturer {
            root: PathBuf,
        }
        impl DbKeyCapturer for FirstLoginCapturer {
            fn capture(&self, _pid: Option<u32>, _timeout: Duration) -> Result<String, CommandError> {
                let target_root = self.root.clone();
                // 构造真实加密库以拿到密钥，但通过后台线程 180ms 后再落盘，模拟真实首次登录延迟
                let staging = TestDir::new("xpa-first-login-stage");
                let fx = Fixture::new(&staging, "wxid_demo_9999");
                fx.session_db(&[SessionSpec {
                    username: "wxid_alice",
                    summary: "首次登录初始化库",
                    last_timestamp: 1_700_000_900,
                    unread: 0,
                    last_msg_type: 1,
                }]);
                let key = fx.key_hex();
                let session_bytes = std::fs::read(
                    fx.account_dir
                        .join("db_storage")
                        .join("session")
                        .join("session.db"),
                )
                .unwrap();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(180));
                    let dest = target_root
                        .join("wxid_demo_9999")
                        .join("db_storage")
                        .join("session")
                        .join("session.db");
                    std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
                    std::fs::write(dest, session_bytes).unwrap();
                });
                Ok(key)
            }
        }

        let fresh_root = TestDir::new("xpa-fresh-first-login");
        let first_login_capturer = FirstLoginCapturer {
            root: fresh_root.to_path_buf(),
        };
        let first_res = capture_windows_db_key_with_account_wait(
            &CaptureWindowsKeyRequest {
                install_dir: Some(yellow_dir.to_string_lossy().to_string()),
                data_dir: Some(fresh_root.to_string_lossy().to_string()),
                yellow_risk_acknowledged: true,
                ..Default::default()
            },
            &store,
            &first_login_capturer,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(first_res.account_id, "wxid_demo_9999");
        assert_eq!(first_res.state, RuntimeReadinessState::Ready);
        assert!(first_res.verified_offline);
    }
}
