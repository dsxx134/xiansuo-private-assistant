//! macOS 端洁净接入层：
//! 1. 独立子进程 5 秒防挂死目录探测（避免触发沙箱/权限阻塞主线程）；
//! 2. 一键拉起系统设置「完全磁盘访问权限」图形页；
//! 3. 多形态本地密钥导入（单一 64 位主密钥 / 分库映射 `wechat-keys.json`）、真实按页只读
//!    SQLCipher 解密核验与 macOS Keychain（通过 `security -i` 标准输入管道，绝不进命令行参数）加密存储。

use std::collections::{BTreeMap, HashMap};
use std::fmt;
#[cfg(target_os = "macos")]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xpa_native::db::{normalize_db_rel_key, Account};
use xpa_native::sqlcipher;

use crate::state::{is_valid_db_key_hex, CommandError, RuntimeReadinessState};

/// 默认目录探测超时时间（毫秒）：5 秒防挂死保护。
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 5_000;

/// macOS 系统设置「完全磁盘访问权限」深链。
pub const MACOS_FULL_DISK_ACCESS_URL: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";

/// macOS Keychain 服务标识（用于加密持久化已验证的只读数据库密钥）。
pub const KEYCHAIN_SERVICE: &str = "com.xiansuo.private-assistant.db-keys";

/// 默认 macOS Keychain 账户槽位名。
pub const DEFAULT_KEYCHAIN_ACCOUNT: &str = "default";

/// 微信 4.x 在 macOS 容器内的默认相对数据目录路径。
pub const MACOS_WECHAT_DATA_REL: &str =
    "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files";

/// 目录探测结果分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryProbeStatus {
    /// 目录存在且可读，已具备磁盘读取权限。
    Readable,
    /// 命中系统权限拦截（`EPERM` / `EACCES`），尚未授予「完全磁盘访问权限」。
    PermissionDenied,
    /// 未检测到本地微信数据目录。
    NotFound,
    /// 独立子进程探测超过超时上限，已主动终止避免主线程卡死。
    TimedOut,
    /// 其他本地文件系统读取错误。
    IoError,
}

/// 探测到的本地微信账号目录摘要（对外只暴露脱敏标签与子目录存在状态，不泄露本机用户根路径）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredAccountSummary {
    /// 脱敏后的展示标识（如 `acc_1 (wxid…0001)`）。
    pub masked_label: String,
    /// 账号目录名（用于本地只读连接与 Keychain 分槽，前端仅展示脱敏标签）。
    pub account_dir_name: String,
    /// 是否检测到 `db_storage` 目录。
    pub has_db_storage: bool,
    /// 是否检测到 `db_storage/sns/sns.db`。
    pub has_sns_db: bool,
    /// 是否检测到 `db_storage/contact/contact.db`。
    pub has_contact_db: bool,
    /// 是否检测到朋友圈本地缓存目录 `Sns/Img`。
    pub has_sns_img_cache: bool,
}

/// 5 秒防挂死目录探测的完整结构化结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryProbeResult {
    /// 当前探测状态。
    pub status: DirectoryProbeStatus,
    /// 映射到的顶层四态（只要未就绪均归为 `env_unready`，可读但尚未导密钥时归为 `key_missing_or_invalid`）。
    pub readiness_state: RuntimeReadinessState,
    /// 是否检测到微信数据目录存在。
    pub data_dir_exists: bool,
    /// 是否已具备完全磁盘访问权限（非 macOS 端在目录可读时为 `true`）。
    pub full_disk_access_granted: bool,
    /// 是否触发了防挂死超时保护。
    pub timed_out: bool,
    /// 本次探测实际耗时（毫秒）。
    pub elapsed_ms: u64,
    /// 探测到的有效账号目录数量。
    pub account_count: usize,
    /// 探测到的账号目录脱敏摘要列表。
    pub discovered_accounts: Vec<DiscoveredAccountSummary>,
    /// 面向用户的清晰状态说明（绝不包含本机用户名路径）。
    pub summary: String,
    /// 建议用户执行的下一步引导动作。
    pub next_action: String,
}

/// 打开 macOS 系统设置「完全磁盘访问权限」页的返回结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSettingsResult {
    /// 是否已成功触发系统设置拉起动作。
    pub opened: bool,
    /// 实际拉起的系统设置深链地址。
    pub target_url: String,
    /// 面向用户的操作提示。
    pub message: String,
}

/// 返回 macOS 默认微信 4.x 数据目录路径（`~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files`）。
#[must_use]
pub fn default_macos_wechat_data_dir() -> Option<PathBuf> {
    dirs::home_dir().map(|home| home.join(MACOS_WECHAT_DATA_REL))
}

/// 将账号目录名做脱敏展示，避免在诊断日志中暴露完整微信号。
#[must_use]
pub fn mask_account_label(dir_name: &str, index: usize) -> String {
    let trimmed = dir_name.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 6 {
        return format!("账号 #{}", index + 1);
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars
        .iter()
        .rev()
        .take(4)
        .copied()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("账号 #{} ({head}…{tail})", index + 1)
}

/// 通过独立子进程以指定超时时间探测微信数据目录可读性。
///
/// 独立子进程隔离确保即使 macOS 沙箱或 TCC 权限检查发生挂死，也会在 `timeout` 内强制终止子进程并
/// 立即返回 [`DirectoryProbeStatus::TimedOut`]（对应 `env_unready`），绝不阻塞主线程或界面。
#[must_use]
pub fn probe_directory_with_timeout(dir: &Path, timeout: Duration) -> DirectoryProbeResult {
    #[cfg(windows)]
    {
        probe_directory_via_read_dir(dir, timeout)
    }
    #[cfg(not(windows))]
    {
        let mut cmd = build_os_dir_probe_command(dir);
        probe_with_command(&mut cmd, Some(dir), timeout)
    }
}

/// 使用默认 5 秒防挂死超时探测 macOS 默认微信 4.x 数据目录。
#[must_use]
pub fn probe_default_macos_wechat_dir(timeout: Duration) -> DirectoryProbeResult {
    let Some(dir) = default_macos_wechat_data_dir() else {
        return DirectoryProbeResult {
            status: DirectoryProbeStatus::NotFound,
            readiness_state: RuntimeReadinessState::EnvUnready,
            data_dir_exists: false,
            full_disk_access_granted: false,
            timed_out: false,
            elapsed_ms: 0,
            account_count: 0,
            discovered_accounts: Vec::new(),
            summary: "无法定位当前用户主目录，暂未检测到微信数据目录。".into(),
            next_action: "请确认已安装微信 4.x 并手动指定只读数据目录。".into(),
        };
    };
    probe_directory_with_timeout(&dir, timeout)
}

#[cfg(any(windows, test))]
fn probe_directory_via_read_dir(dir: &Path, timeout: Duration) -> DirectoryProbeResult {
    use std::io::ErrorKind;
    use std::sync::mpsc;

    #[derive(Debug)]
    enum ReadDirOutcome {
        Readable(Vec<DiscoveredAccountSummary>),
        PermissionDenied,
        NotFound,
        IoError,
    }

    let started = Instant::now();
    let dir_owned = dir.to_path_buf();
    let (tx, rx) = mpsc::channel();

    let spawn_res = std::thread::Builder::new()
        .name("xpa-dir-probe".into())
        .spawn(move || {
            let outcome = match std::fs::read_dir(&dir_owned) {
                Ok(entries) => {
                    let mut names = Vec::new();
                    for entry in entries.flatten() {
                        names.push(entry.file_name().to_string_lossy().into_owned());
                    }
                    let accounts = summarize_discovered_account_names(&dir_owned, &names);
                    ReadDirOutcome::Readable(accounts)
                }
                Err(err) => match err.kind() {
                    ErrorKind::NotFound => ReadDirOutcome::NotFound,
                    ErrorKind::PermissionDenied => ReadDirOutcome::PermissionDenied,
                    _ => ReadDirOutcome::IoError,
                },
            };
            let _ = tx.send(outcome);
        });

    if spawn_res.is_err() {
        return build_io_error_probe_result(
            started,
            "无法启动只读目录探测工作线程，请检查本机运行环境。",
        );
    }

    match rx.recv_timeout(timeout) {
        Ok(ReadDirOutcome::Readable(discovered_accounts)) => {
            build_readable_probe_result(started, discovered_accounts)
        }
        Ok(ReadDirOutcome::PermissionDenied) => build_permission_denied_probe_result(started),
        Ok(ReadDirOutcome::NotFound) => build_not_found_probe_result(started),
        Ok(ReadDirOutcome::IoError) | Err(mpsc::RecvTimeoutError::Disconnected) => {
            build_io_error_probe_result(
                started,
                "本地微信数据目录读取失败，已按未就绪状态安全拦停。",
            )
        }
        Err(mpsc::RecvTimeoutError::Timeout) => build_timed_out_probe_result(started, timeout),
    }
}

#[cfg(not(windows))]
fn build_os_dir_probe_command(dir: &Path) -> Command {
    let mut cmd = Command::new("/bin/ls");
    cmd.env("LC_ALL", "C").arg("-1A").arg("--").arg(dir);
    cmd
}

/// 使用自定义子进程命令执行带超时防挂死保护的目录探测（便于单元测试模拟沙箱挂死超时）。
#[must_use]
pub fn probe_with_command(
    cmd: &mut Command,
    inspect_dir: Option<&Path>,
    timeout: Duration,
) -> DirectoryProbeResult {
    let started = Instant::now();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let Ok(mut child) = cmd.spawn() else {
        return build_io_error_probe_result(
            started,
            "无法启动只读目录探测子进程，请检查本机运行环境。",
        );
    };

    let poll_interval = Duration::from_millis(20);
    let status = loop {
        match child.try_wait() {
            Ok(Some(exit_status)) => break Some(exit_status),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                let remaining = timeout.saturating_sub(started.elapsed());
                std::thread::sleep(remaining.min(poll_interval));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return build_io_error_probe_result(
                    started,
                    "等待只读目录探测子进程时出现系统异常。",
                );
            }
        }
    };

    let Some(exit_status) = status else {
        return build_timed_out_probe_result(started, timeout);
    };

    let output = child.wait_with_output();
    let (stdout_text, stderr_text) = match output {
        Ok(out) => (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ),
        Err(_) => (String::new(), String::new()),
    };

    if exit_status.success() {
        let discovered_accounts = inspect_dir
            .map(|dir| summarize_discovered_accounts(dir, &stdout_text))
            .unwrap_or_default();
        return build_readable_probe_result(started, discovered_accounts);
    }

    let stderr_lower = stderr_text.to_ascii_lowercase();
    if is_permission_denied_stderr(&stderr_lower) {
        return build_permission_denied_probe_result(started);
    }

    if is_not_found_stderr(&stderr_lower) {
        return build_not_found_probe_result(started);
    }

    build_io_error_probe_result(started, "本地微信数据目录读取失败，已按未就绪状态安全拦停。")
}

fn build_readable_probe_result(
    started: Instant,
    discovered_accounts: Vec<DiscoveredAccountSummary>,
) -> DirectoryProbeResult {
    let account_count = discovered_accounts.len();
    DirectoryProbeResult {
        status: DirectoryProbeStatus::Readable,
        readiness_state: RuntimeReadinessState::KeyMissingOrInvalid,
        data_dir_exists: true,
        full_disk_access_granted: true,
        timed_out: false,
        elapsed_ms: elapsed_ms(started),
        account_count,
        discovered_accounts,
        summary: if account_count > 0 {
            format!("已通过磁盘权限体检，检测到 {account_count} 个本地微信账号目录（只读）。")
        } else {
            "微信数据目录可读，已通过完全磁盘访问权限体检。".into()
        },
        next_action: "进入下一步：导入 64 位主密钥或 wechat-keys.json 开始离线只读同步。".into(),
    }
}

fn build_permission_denied_probe_result(started: Instant) -> DirectoryProbeResult {
    DirectoryProbeResult {
        status: DirectoryProbeStatus::PermissionDenied,
        readiness_state: RuntimeReadinessState::EnvUnready,
        data_dir_exists: true,
        full_disk_access_granted: false,
        timed_out: false,
        elapsed_ms: elapsed_ms(started),
        account_count: 0,
        discovered_accounts: Vec::new(),
        summary: "检测到微信沙箱目录受系统权限保护（EPERM），尚未授予完全磁盘访问权限。".into(),
        next_action: "请点击「打开系统设置」前往「完全磁盘访问权限」勾选本应用，授权后将自动亮绿灯。"
            .into(),
    }
}

fn build_not_found_probe_result(started: Instant) -> DirectoryProbeResult {
    DirectoryProbeResult {
        status: DirectoryProbeStatus::NotFound,
        readiness_state: RuntimeReadinessState::EnvUnready,
        data_dir_exists: false,
        full_disk_access_granted: false,
        timed_out: false,
        elapsed_ms: elapsed_ms(started),
        account_count: 0,
        discovered_accounts: Vec::new(),
        summary: "未检测到本地微信 4.x 数据目录。".into(),
        next_action: "请先在本机安装并登录桌面版微信 4.x，或授予磁盘权限后重新体检。".into(),
    }
}

fn build_timed_out_probe_result(started: Instant, timeout: Duration) -> DirectoryProbeResult {
    DirectoryProbeResult {
        status: DirectoryProbeStatus::TimedOut,
        readiness_state: RuntimeReadinessState::EnvUnready,
        data_dir_exists: false,
        full_disk_access_granted: false,
        timed_out: true,
        elapsed_ms: elapsed_ms(started),
        account_count: 0,
        discovered_accounts: Vec::new(),
        summary: format!(
            "微信容器目录探测超过 {} 秒未响应，已触发防挂死保护并安全返回。",
            timeout.as_secs().max(1)
        ),
        next_action: "请前往系统设置「隐私与安全性 → 完全磁盘访问权限」勾选本应用后重新体检。"
            .into(),
    }
}

fn build_io_error_probe_result(started: Instant, summary: &str) -> DirectoryProbeResult {
    DirectoryProbeResult {
        status: DirectoryProbeStatus::IoError,
        readiness_state: RuntimeReadinessState::EnvUnready,
        data_dir_exists: false,
        full_disk_access_granted: false,
        timed_out: false,
        elapsed_ms: elapsed_ms(started),
        account_count: 0,
        discovered_accounts: Vec::new(),
        summary: summary.into(),
        next_action: "请确认已授予「完全磁盘访问权限」且微信数据目录可正常访问后重试。".into(),
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn is_permission_denied_stderr(stderr_lower: &str) -> bool {
    stderr_lower.contains("operation not permitted")
        || stderr_lower.contains("permission denied")
        || stderr_lower.contains("access is denied")
        || stderr_lower.contains("eperm")
        || stderr_lower.contains("eacces")
}

fn is_not_found_stderr(stderr_lower: &str) -> bool {
    stderr_lower.contains("no such file or directory")
        || stderr_lower.contains("file not found")
        || stderr_lower.contains("cannot find the path")
        || stderr_lower.contains("enoent")
}

fn summarize_discovered_accounts(dir: &Path, ls_stdout: &str) -> Vec<DiscoveredAccountSummary> {
    let names: Vec<String> = ls_stdout.lines().map(str::to_owned).collect();
    summarize_discovered_account_names(dir, &names)
}

fn summarize_discovered_account_names(
    dir: &Path,
    raw_names: &[String],
) -> Vec<DiscoveredAccountSummary> {
    let mut entries: Vec<&str> = raw_names
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with('.')
                && !line.eq_ignore_ascii_case("all_users")
                && !line.eq_ignore_ascii_case("backup")
                && !line.eq_ignore_ascii_case("wmpf")
        })
        .collect();
    entries.sort_unstable();

    let mut accounts = Vec::new();
    for name in entries {
        let candidate = dir.join(name);
        if !candidate.is_dir() {
            continue;
        }
        let db_storage = candidate.join("db_storage");
        if !db_storage.is_dir() {
            continue;
        }
        let has_sns_db = db_storage.join("sns").join("sns.db").is_file();
        let has_contact_db = db_storage.join("contact").join("contact.db").is_file();
        let has_sns_img_cache = find_sns_img_cache_dir(&candidate).is_some();
        let idx = accounts.len();
        accounts.push(DiscoveredAccountSummary {
            masked_label: mask_account_label(name, idx),
            account_dir_name: name.to_string(),
            has_db_storage: true,
            has_sns_db,
            has_contact_db,
            has_sns_img_cache,
        });
    }
    accounts
}

/// 在账号目录下定位朋友圈本地图片缓存目录（支持 `Sns/Img` 与 `cache/*/Sns/Img` 常见布局）。
#[must_use]
pub fn find_sns_img_cache_dir(account_dir: &Path) -> Option<PathBuf> {
    let direct = account_dir.join("Sns").join("Img");
    if direct.is_dir() {
        return Some(direct);
    }
    let lower_direct = account_dir.join("sns").join("img");
    if lower_direct.is_dir() {
        return Some(lower_direct);
    }
    let cache_dir = account_dir.join("cache");
    if let Ok(entries) = std::fs::read_dir(&cache_dir) {
        let mut subdirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        subdirs.sort();
        for sub in subdirs {
            let nested = sub.join("Sns").join("Img");
            if nested.is_dir() {
                return Some(nested);
            }
        }
    }
    None
}

/// 一键拉起 macOS 系统设置「完全磁盘访问权限」页。
///
/// # Errors
///
/// 在非 macOS 平台调用，或无法启动 `/usr/bin/open` 时返回结构化 [`CommandError`]。
pub fn open_full_disk_access_settings() -> Result<OpenSettingsResult, CommandError> {
    #[cfg(target_os = "macos")]
    {
        let status = Command::new("/usr/bin/open")
            .arg(MACOS_FULL_DISK_ACCESS_URL)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| CommandError {
                code: "OPEN_SETTINGS_FAILED".into(),
                state: RuntimeReadinessState::EnvUnready,
                message: "无法拉起 macOS 系统设置「完全磁盘访问权限」页。".into(),
                recoverable: true,
                next_action:
                    "请手动打开「系统设置 → 隐私与安全性 → 完全磁盘访问权限」并勾选本应用。".into(),
            })?;
        if !status.success() {
            return Err(CommandError {
                code: "OPEN_SETTINGS_FAILED".into(),
                state: RuntimeReadinessState::EnvUnready,
                message: "系统设置返回非零状态，未能自动跳转权限页。".into(),
                recoverable: true,
                next_action:
                    "请手动打开「系统设置 → 隐私与安全性 → 完全磁盘访问权限」并勾选本应用。".into(),
            });
        }
        Ok(OpenSettingsResult {
            opened: true,
            target_url: MACOS_FULL_DISK_ACCESS_URL.into(),
            message: "已打开系统设置「完全磁盘访问权限」页，勾选本应用后将自动复检并亮绿灯。"
                .into(),
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(CommandError {
            code: "PLATFORM_UNSUPPORTED".into(),
            state: RuntimeReadinessState::EnvUnready,
            message: "仅 macOS 平台需要打开「完全磁盘访问权限」系统设置。".into(),
            recoverable: true,
            next_action: "当前平台无需配置 macOS 磁盘权限，请直接按平台引导继续。".into(),
        })
    }
}

// ───────────────────────── 本地多形态密钥导入与真实按页只读核验 ─────────────────────────

/// 导入的本地密钥形态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyImportFormat {
    /// 单一 64 位十六进制主密钥。
    SingleMasterKey,
    /// 按数据库路径映射的 `wechat-keys.json`（如 `sns/sns.db`、`contact/contact.db`、`message/message_*.db`）。
    PerDbJson,
}

/// 解析后的本地密钥包（自定义 [`fmt::Debug`] 实现，绝不打印任何明文密钥字节）。
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedKeyBundle {
    /// 导入形态。
    pub format: KeyImportFormat,
    /// 可选主密钥（32 字节原始密钥）。
    pub master_key: Option<[u8; 32]>,
    /// 按归一化相对路径映射的分库密钥（如 `sns/sns.db` → 32 字节原始密钥）。
    pub db_keys: BTreeMap<String, [u8; 32]>,
}

impl fmt::Debug for ParsedKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedKeyBundle")
            .field("format", &self.format)
            .field("has_master_key", &self.master_key.is_some())
            .field("db_key_count", &self.db_keys.len())
            .finish()
    }
}

impl ParsedKeyBundle {
    /// 返回密钥包内包含的有效密钥条目数。
    #[must_use]
    pub fn key_count(&self) -> usize {
        if self.db_keys.is_empty() {
            usize::from(self.master_key.is_some())
        } else {
            self.db_keys.len()
        }
    }

    /// 转换为只读 [`Account`] 句柄（按库查找分库密钥，未单独指定时回退主密钥）。
    ///
    /// # Errors
    ///
    /// `db_storage` 不存在或密钥包为空时返回错误。
    pub fn open_read_only_account(&self, db_storage: &Path) -> anyhow::Result<Account> {
        let map: HashMap<String, [u8; 32]> = self
            .db_keys
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        Account::from_db_keys(db_storage.to_path_buf(), self.master_key, map)
    }

    /// 序列化为用于 Keychain 加密持久化的纯十六进制编码 JSON 负载（不含引号与换行）。
    fn encode_for_keychain(&self) -> Result<String, CommandError> {
        #[derive(Serialize)]
        struct StoredBundle {
            format: KeyImportFormat,
            #[serde(skip_serializing_if = "Option::is_none")]
            master_key_hex: Option<String>,
            #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
            db_keys_hex: BTreeMap<String, String>,
        }
        let stored = StoredBundle {
            format: self.format,
            master_key_hex: self.master_key.map(|k| xpa_native::db::hex(&k)),
            db_keys_hex: self
                .db_keys
                .iter()
                .map(|(path, key)| (path.clone(), xpa_native::db::hex(key)))
                .collect(),
        };
        let json_bytes = serde_json::to_vec(&stored).map_err(|_| CommandError {
            code: "KEYCHAIN_SERIALIZE_FAILED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "无法序列化已验证密钥包用于本地加密存储。".into(),
            recoverable: true,
            next_action: "请重试导入密钥。".into(),
        })?;
        Ok(xpa_native::db::hex(&json_bytes))
    }

    /// 从 Keychain 读出的十六进制负载还原 [`ParsedKeyBundle`]。
    fn decode_from_keychain(hex_payload: &str) -> Result<Self, CommandError> {
        #[derive(Deserialize)]
        struct StoredBundle {
            format: KeyImportFormat,
            #[serde(default)]
            master_key_hex: Option<String>,
            #[serde(default)]
            db_keys_hex: BTreeMap<String, String>,
        }
        let raw_bytes = decode_hex_bytes(hex_payload.trim()).ok_or_else(|| CommandError {
            code: "KEYCHAIN_CORRUPTED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "本地 Keychain 中保存的密钥数据格式已损坏。".into(),
            recoverable: true,
            next_action: "请重新导入 64 位主密钥或 wechat-keys.json 文件。".into(),
        })?;
        let stored: StoredBundle = serde_json::from_slice(&raw_bytes).map_err(|_| CommandError {
            code: "KEYCHAIN_CORRUPTED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "本地 Keychain 中保存的密钥数据无法解析。".into(),
            recoverable: true,
            next_action: "请重新导入 64 位主密钥或 wechat-keys.json 文件。".into(),
        })?;
        let master_key = match stored.master_key_hex {
            Some(hex_str) => Some(parse_single_hex_key(&hex_str)?),
            None => None,
        };
        let mut db_keys = BTreeMap::new();
        for (path, hex_str) in stored.db_keys_hex {
            db_keys.insert(normalize_db_rel_key(&path), parse_single_hex_key(&hex_str)?);
        }
        if master_key.is_none() && db_keys.is_empty() {
            return Err(CommandError {
                code: "KEY_MISSING".into(),
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                message: "本地 Keychain 中不包含任何有效密钥。".into(),
                recoverable: true,
                next_action: "请重新导入 64 位主密钥或 wechat-keys.json 文件。".into(),
            });
        }
        Ok(Self {
            format: stored.format,
            master_key,
            db_keys,
        })
    }
}

fn decode_hex_bytes(hex_str: &str) -> Option<Vec<u8>> {
    if hex_str.is_empty() || !hex_str.len().is_multiple_of(2) || !hex_str.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(hex_str.len() / 2);
    let bytes = hex_str.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

fn parse_single_hex_key(raw: &str) -> Result<[u8; 32], CommandError> {
    let trimmed = raw.trim();
    if !is_valid_db_key_hex(trimmed) {
        return Err(CommandError {
            code: "KEY_INVALID_FORMAT".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "密钥格式不合法：每条数据库密钥必须为精确的 64 位十六进制字符串。".into(),
            recoverable: true,
            next_action: "请核对导入的 64 位主密钥或 wechat-keys.json 内容后重试。".into(),
        });
    }
    sqlcipher::parse_key(trimmed).map_err(|_| CommandError {
        code: "KEY_INVALID_FORMAT".into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
        message: "密钥解析失败：检测到非法十六进制字符。".into(),
        recoverable: true,
        next_action: "请核对导入的 64 位主密钥或 wechat-keys.json 内容后重试。".into(),
    })
}

/// 解析用户导入的本地密钥文本（支持单一 64 位十六进制主密钥或按库映射的 `wechat-keys.json`）。
///
/// 任何格式错误均返回 `key_missing_or_invalid` 对应结构化错误，且绝不回显原始输入密钥。
///
/// # Errors
///
/// 输入为空、JSON 语法错误、缺少有效密钥或任一密钥不是合法 64 位十六进制时返回 [`CommandError`]。
pub fn parse_key_import_content(raw: &str) -> Result<ParsedKeyBundle, CommandError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CommandError {
            code: "KEY_MISSING".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "未提供数据库密钥内容。".into(),
            recoverable: true,
            next_action: "请粘贴 64 位主密钥，或选择本地 wechat-keys.json 密钥文件导入。".into(),
        });
    }

    // 1. 纯文本单一 64 位十六进制主密钥
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        let key = parse_single_hex_key(trimmed)?;
        return Ok(ParsedKeyBundle {
            format: KeyImportFormat::SingleMasterKey,
            master_key: Some(key),
            db_keys: BTreeMap::new(),
        });
    }

    // 2. JSON 形态（wechat-keys.json）
    let value: Value = serde_json::from_str(trimmed).map_err(|_| CommandError {
        code: "KEY_INVALID_FORMAT".into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
        message: "wechat-keys.json 解析失败：JSON 语法不合法。".into(),
        recoverable: true,
        next_action: "请确认导入的是有效的 JSON 密钥映射文件，或直接粘贴 64 位主密钥。".into(),
    })?;

    let Value::Object(root) = value else {
        return Err(CommandError {
            code: "KEY_INVALID_FORMAT".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "wechat-keys.json 顶层必须为 JSON 对象。".into(),
            recoverable: true,
            next_action: "请提供按库映射的 JSON 对象（如 sns/sns.db、contact/contact.db）或单一 64 位主密钥。"
                .into(),
        });
    };

    // 支持包装键 `keys` / `databases`
    let target_map = if let Some(Value::Object(inner)) = root.get("keys") {
        inner
    } else if let Some(Value::Object(inner)) = root.get("databases") {
        inner
    } else {
        &root
    };

    // 支持单主密钥 JSON，例如 { "db_key": "<64-hex>" } / { "master_key": "<64-hex>" }
    if target_map.len() == 1 {
        if let Some((only_k, Value::String(only_v))) = target_map.iter().next() {
            if matches!(
                only_k.to_ascii_lowercase().as_str(),
                "key" | "db_key" | "raw_key" | "master_key" | "dbkey" | "rawkey" | "masterkey"
            ) {
                let key = parse_single_hex_key(only_v)?;
                return Ok(ParsedKeyBundle {
                    format: KeyImportFormat::SingleMasterKey,
                    master_key: Some(key),
                    db_keys: BTreeMap::new(),
                });
            }
        }
    }

    let mut master_key = None;
    let mut db_keys = BTreeMap::new();
    for (raw_k, raw_v) in target_map {
        let lower_k = raw_k.trim().to_ascii_lowercase();
        if matches!(
            lower_k.as_str(),
            "master_key" | "masterkey" | "default_key" | "raw_key" | "db_key"
        ) {
            let Some(hex_str) = raw_v.as_str() else {
                return Err(CommandError {
                    code: "KEY_INVALID_FORMAT".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: "密钥文件中的主密钥字段必须为 64 位十六进制字符串。".into(),
                    recoverable: true,
                    next_action: "请检查 wechat-keys.json 中的密钥格式后重新导入。".into(),
                });
            };
            master_key = Some(parse_single_hex_key(hex_str)?);
            continue;
        }
        // 忽略常见非密钥元信息字段（如 version、account、generated_at），其余数据库键必须严格校验
        if matches!(
            lower_k.as_str(),
            "version" | "account" | "generated_at" | "updated_at" | "comment" | "note"
        ) {
            continue;
        }
        let hex_str = match raw_v {
            Value::String(s) => s.as_str(),
            Value::Object(obj) => obj
                .get("key")
                .or_else(|| obj.get("raw_key"))
                .or_else(|| obj.get("db_key"))
                .and_then(Value::as_str)
                .ok_or_else(|| CommandError {
                    code: "KEY_INVALID_FORMAT".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: format!("数据库条目 `{raw_k}` 缺少有效的 64 位十六进制密钥字段。"),
                    recoverable: true,
                    next_action: "请确保每个数据库映射项对应 64 位十六进制字符串或含 key 字段的对象。"
                        .into(),
                })?,
            _ => {
                return Err(CommandError {
                    code: "KEY_INVALID_FORMAT".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: format!("数据库条目 `{raw_k}` 的值类型无效。"),
                    recoverable: true,
                    next_action: "请检查 wechat-keys.json 格式后重新导入。".into(),
                });
            }
        };
        let norm_path = normalize_db_rel_key(raw_k);
        if norm_path.is_empty() {
            return Err(CommandError {
                code: "KEY_INVALID_FORMAT".into(),
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                message: "wechat-keys.json 中存在空的数据库路径键。".into(),
                recoverable: true,
                next_action: "请清理无效条目后重新导入。".into(),
            });
        }
        let parsed = parse_single_hex_key(hex_str)?;
        db_keys.insert(norm_path, parsed);
    }

    if db_keys.is_empty() {
        if master_key.is_some() {
            return Ok(ParsedKeyBundle {
                format: KeyImportFormat::SingleMasterKey,
                master_key,
                db_keys,
            });
        }
        return Err(CommandError {
            code: "KEY_MISSING".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "wechat-keys.json 中未找到任何数据库密钥映射。".into(),
            recoverable: true,
            next_action:
                "请确保文件包含 sns/sns.db、contact/contact.db 或 message/message_*.db 等密钥条目。"
                    .into(),
        });
    }

    Ok(ParsedKeyBundle {
        format: KeyImportFormat::PerDbJson,
        master_key,
        db_keys,
    })
}

/// 从本地文件读取并解析密钥（支持 `.txt` 单主密钥或 `wechat-keys.json`）。
///
/// # Errors
///
/// 文件不可读或内容格式非法时返回 [`CommandError`]。
pub fn parse_key_import_file(path: &Path) -> Result<ParsedKeyBundle, CommandError> {
    let raw = std::fs::read_to_string(path).map_err(|_| CommandError {
        code: "KEY_FILE_UNREADABLE".into(),
        state: RuntimeReadinessState::KeyMissingOrInvalid,
        message: "无法读取指定的本地密钥文件，请确认文件存在且具备只读权限。".into(),
        recoverable: true,
        next_action: "请重新选择可读的密钥文件，或直接粘贴密钥内容。".into(),
    })?;
    parse_key_import_content(&raw)
}

/// 真实按页只读 SQLCipher 密钥校验结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyVerificationReport {
    /// 导入的密钥形态。
    pub format: KeyImportFormat,
    /// 已通过真实按页只读 SQLCipher 解密与 schema 核验的相对库路径列表。
    pub verified_databases: Vec<String>,
    /// 导入的有效密钥条目数。
    pub key_count: usize,
    /// 始终以纯只读按页解密核验。
    pub read_only_verified: bool,
}

/// 使用真实按页只读 SQLCipher 引擎核验导入密钥能否解开 `db_storage` 下的目标数据库。
///
/// # Errors
///
/// - `db_storage` 不存在或缺少目标 `.db` 文件时返回 `env_unready`；
/// - 任一目标库解密或 HMAC 校验失败时返回 `key_missing_or_invalid`（`KEY_MISMATCH`），绝不泄露密钥原文。
pub fn verify_key_bundle_against_db_storage(
    bundle: &ParsedKeyBundle,
    db_storage: &Path,
) -> Result<KeyVerificationReport, CommandError> {
    if !db_storage.is_dir() {
        return Err(CommandError {
            code: "ENV_UNREADY".into(),
            state: RuntimeReadinessState::EnvUnready,
            message: "未检测到目标账号的 db_storage 数据库目录。".into(),
            recoverable: true,
            next_action: "请先完成完全磁盘访问权限授权并选择有效微信账号目录。".into(),
        });
    }

    let targets = collect_verification_targets(bundle, db_storage);
    if targets.is_empty() {
        return Err(CommandError {
            code: "DB_FILES_NOT_FOUND".into(),
            state: RuntimeReadinessState::EnvUnready,
            message: "目标账号的 db_storage 下未找到可核验的微信数据库文件（如 sns/sns.db、contact/contact.db 或 message/message_*.db）。"
                .into(),
            recoverable: true,
            next_action: "请确认选择了正确的微信账号目录且已登录同步过本地数据。".into(),
        });
    }

    let account = bundle
        .open_read_only_account(db_storage)
        .map_err(|_| CommandError {
            code: "KEY_MISSING".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "无法使用当前密钥包初始化只读数据库会话。".into(),
            recoverable: true,
            next_action: "请重新导入有效的 64 位主密钥或 wechat-keys.json。".into(),
        })?;

    let mut verified_databases = Vec::with_capacity(targets.len());
    for (rel, full_path) in targets {
        if account.verify_db_readable(&full_path).is_err() {
            return Err(CommandError {
                code: "KEY_MISMATCH".into(),
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                message: format!(
                    "密钥核验失败：无法按页只读解开目标库 `{rel}`（密钥与当前账号数据库不匹配或库文件损坏）。"
                ),
                recoverable: true,
                next_action: "请确认导入的密钥属于当前选中的微信账号后重新导入。".into(),
            });
        }
        verified_databases.push(rel);
    }

    Ok(KeyVerificationReport {
        format: bundle.format,
        verified_databases,
        key_count: bundle.key_count(),
        read_only_verified: true,
    })
}

fn collect_verification_targets(
    bundle: &ParsedKeyBundle,
    db_storage: &Path,
) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    if bundle.format == KeyImportFormat::PerDbJson && !bundle.db_keys.is_empty() {
        for rel in bundle.db_keys.keys() {
            let direct = db_storage.join(rel);
            if direct.is_file() {
                out.push((rel.clone(), direct));
                continue;
            }
            // 支持仅以文件名映射的条目，例如 "sns.db" -> "sns/sns.db"
            for subdir in ["sns", "contact", "session", "message"] {
                let candidate = db_storage.join(subdir).join(rel);
                if candidate.is_file() {
                    out.push((format!("{subdir}/{rel}"), candidate));
                    break;
                }
            }
        }
        return out;
    }

    for rel in [
        "sns/sns.db",
        "contact/contact.db",
        "session/session.db",
        "message/message_0.db",
    ] {
        let p = db_storage.join(rel);
        if p.is_file() {
            out.push((rel.to_string(), p));
        }
    }

    // 若 message_0.db 不存在，则补充扫描 message/message_*.db
    let msg_dir = db_storage.join("message");
    if let Ok(entries) = std::fs::read_dir(&msg_dir) {
        let mut extra_msgs: Vec<String> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let lower = name.to_ascii_lowercase();
                if lower.starts_with("message_")
                    && lower.ends_with(".db")
                    && !lower.contains("fts")
                    && e.path().is_file()
                {
                    Some(format!("message/{name}"))
                } else {
                    None
                }
            })
            .collect();
        extra_msgs.sort();
        for rel in extra_msgs {
            if !out.iter().any(|(existing, _)| existing == &rel) {
                let p = db_storage.join(&rel);
                out.push((rel, p));
            }
        }
    }

    out
}

// ───────────────────────── macOS Keychain 加密存储抽象 ─────────────────────────

/// 本地安全密钥存储接口（macOS 生产使用系统 Keychain，单测与跨平台可使用内存实现）。
pub trait KeyStore: fmt::Debug {
    /// 加密保存已验证的密钥包。
    ///
    /// # Errors
    ///
    /// 写入系统凭据库失败时返回结构化 [`CommandError`]。
    fn save(&self, account_slot: &str, bundle: &ParsedKeyBundle) -> Result<(), CommandError>;

    /// 读取指定槽位已保存的密钥包；不存在时返回 `Ok(None)`。
    ///
    /// # Errors
    ///
    /// 读取或解码失败时返回结构化 [`CommandError`]。
    fn load(&self, account_slot: &str) -> Result<Option<ParsedKeyBundle>, CommandError>;

    /// 删除指定槽位已保存的密钥包；已存在并删除返回 `Ok(true)`，原本不存在返回 `Ok(false)`。
    ///
    /// # Errors
    ///
    /// 删除失败时返回结构化 [`CommandError`]。
    fn delete(&self, account_slot: &str) -> Result<bool, CommandError>;
}

/// 将 Keychain 槽位名清洗为安全字符集（`[A-Za-z0-9._-]`），防止任何命令注入。
#[must_use]
pub fn sanitize_keychain_slot(slot: &str) -> String {
    let cleaned: String = slot
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        DEFAULT_KEYCHAIN_ACCOUNT.to_string()
    } else {
        cleaned
    }
}

/// 基于 macOS 原生 `/usr/bin/security` Keychain 的安全密钥存储实现。
///
/// 写入时通过 `security -i` 的标准输入管道传入十六进制编码后的密钥负载，绝不将密钥暴露在进程命令行参数中。
#[derive(Clone, Debug)]
pub struct MacOsKeychainStore {
    service: String,
    custom_keychain: Option<PathBuf>,
}

impl Default for MacOsKeychainStore {
    fn default() -> Self {
        Self::new(KEYCHAIN_SERVICE)
    }
}

impl MacOsKeychainStore {
    /// 使用指定服务名创建 macOS Keychain 存储。
    #[must_use]
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            custom_keychain: None,
        }
    }

    /// 指向隔离的自定义 `.keychain-db` 文件（供自动化测试验真，不触碰宿主机用户登录钥匙串）。
    #[must_use]
    pub fn with_custom_keychain(mut self, keychain_path: PathBuf) -> Self {
        self.custom_keychain = Some(keychain_path);
        self
    }
}

impl KeyStore for MacOsKeychainStore {
    fn save(&self, account_slot: &str, bundle: &ParsedKeyBundle) -> Result<(), CommandError> {
        #[cfg(target_os = "macos")]
        {
            let slot = sanitize_keychain_slot(account_slot);
            let service = sanitize_keychain_slot(&self.service);
            let payload = bundle.encode_for_keychain()?;

            let mut child = Command::new("/usr/bin/security")
                .arg("-i")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|_| CommandError {
                    code: "KEYCHAIN_UNAVAILABLE".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: "无法调用 macOS Keychain 工具保存密钥。".into(),
                    recoverable: true,
                    next_action: "请确认 macOS 钥匙串服务可用后重试。".into(),
                })?;

            if let Some(mut stdin) = child.stdin.take() {
                let cmd_line = match &self.custom_keychain {
                    Some(kc) => format!(
                        "add-generic-password -U -a {slot} -s {service} -w {payload} \"{}\"\n",
                        kc.display()
                    ),
                    None => format!(
                        "add-generic-password -U -a {slot} -s {service} -w {payload}\n"
                    ),
                };
                stdin.write_all(cmd_line.as_bytes()).map_err(|_| CommandError {
                    code: "KEYCHAIN_WRITE_FAILED".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: "向 macOS Keychain 写入已验证密钥失败。".into(),
                    recoverable: true,
                    next_action: "请确认当前登录钥匙串已解锁后重试。".into(),
                })?;
            }

            let output = child.wait_with_output().map_err(|_| CommandError {
                code: "KEYCHAIN_WRITE_FAILED".into(),
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                message: "等待 macOS Keychain 写入完成时失败。".into(),
                recoverable: true,
                next_action: "请重试导入并保存密钥。".into(),
            })?;
            if !output.status.success() {
                return Err(CommandError {
                    code: "KEYCHAIN_WRITE_FAILED".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: "macOS Keychain 拒绝保存密钥（可能钥匙串已锁定或权限受限）。".into(),
                    recoverable: true,
                    next_action: "请解锁系统登录钥匙串后重新保存。".into(),
                });
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (&self.service, &self.custom_keychain, account_slot, bundle);
            Err(CommandError {
                code: "KEYCHAIN_UNSUPPORTED".into(),
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                message: "macOS Keychain 仅在苹果电脑端可用。".into(),
                recoverable: true,
                next_action: "当前平台请使用对应系统的凭据存储。".into(),
            })
        }
    }

    fn load(&self, account_slot: &str) -> Result<Option<ParsedKeyBundle>, CommandError> {
        #[cfg(target_os = "macos")]
        {
            let slot = sanitize_keychain_slot(account_slot);
            let service = sanitize_keychain_slot(&self.service);
            let mut cmd = Command::new("/usr/bin/security");
            cmd.args(["find-generic-password", "-a", &slot, "-s", &service, "-w"]);
            if let Some(kc) = &self.custom_keychain {
                cmd.arg(kc);
            }
            let output = cmd
                .stdin(Stdio::null())
                .output()
                .map_err(|_| CommandError {
                    code: "KEYCHAIN_UNAVAILABLE".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: "无法访问 macOS Keychain 读取已保存密钥。".into(),
                    recoverable: true,
                    next_action: "请重新导入本地密钥文件。".into(),
                })?;
            if !output.status.success() {
                // exit code 44 = errSecItemNotFound
                if output.status.code() == Some(44) {
                    return Ok(None);
                }
                let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
                if stderr.contains("could not be found") || stderr.contains("item not found") {
                    return Ok(None);
                }
                return Err(CommandError {
                    code: "KEYCHAIN_READ_FAILED".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: "无法从 macOS Keychain 读取密钥（钥匙串可能已锁定）。".into(),
                    recoverable: true,
                    next_action: "请解锁登录钥匙串或重新导入密钥。".into(),
                });
            }
            let payload = String::from_utf8_lossy(&output.stdout);
            if payload.trim().is_empty() {
                return Ok(None);
            }
            ParsedKeyBundle::decode_from_keychain(&payload).map(Some)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = account_slot;
            Ok(None)
        }
    }

    fn delete(&self, account_slot: &str) -> Result<bool, CommandError> {
        #[cfg(target_os = "macos")]
        {
            let slot = sanitize_keychain_slot(account_slot);
            let service = sanitize_keychain_slot(&self.service);
            let mut cmd = Command::new("/usr/bin/security");
            cmd.args(["delete-generic-password", "-a", &slot, "-s", &service]);
            if let Some(kc) = &self.custom_keychain {
                cmd.arg(kc);
            }
            let output = cmd
                .stdin(Stdio::null())
                .output()
                .map_err(|_| CommandError {
                    code: "KEYCHAIN_UNAVAILABLE".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: "无法调用 macOS Keychain 删除密钥。".into(),
                    recoverable: true,
                    next_action: "请重试或前往钥匙串访问手动清理。".into(),
                })?;
            if output.status.success() {
                return Ok(true);
            }
            if output.status.code() == Some(44) {
                return Ok(false);
            }
            let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
            if stderr.contains("could not be found") || stderr.contains("item not found") {
                return Ok(false);
            }
            Err(CommandError {
                code: "KEYCHAIN_DELETE_FAILED".into(),
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                message: "从 macOS Keychain 删除密钥失败。".into(),
                recoverable: true,
                next_action: "请确认钥匙串已解锁后重试。".into(),
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = account_slot;
            Ok(false)
        }
    }
}

/// 内存密钥存储（供跨平台单元测试与非持久化会话使用）。
#[derive(Default)]
pub struct InMemoryKeyStore {
    entries: std::sync::Mutex<HashMap<String, String>>,
}

impl fmt::Debug for InMemoryKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryKeyStore").finish_non_exhaustive()
    }
}

impl KeyStore for InMemoryKeyStore {
    fn save(&self, account_slot: &str, bundle: &ParsedKeyBundle) -> Result<(), CommandError> {
        let slot = sanitize_keychain_slot(account_slot);
        let payload = bundle.encode_for_keychain()?;
        let mut guard = self.entries.lock().map_err(|_| CommandError {
            code: "KEYSTORE_LOCKED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "内存密钥存储状态异常。".into(),
            recoverable: true,
            next_action: "请重试导入密钥。".into(),
        })?;
        guard.insert(slot, payload);
        Ok(())
    }

    fn load(&self, account_slot: &str) -> Result<Option<ParsedKeyBundle>, CommandError> {
        let slot = sanitize_keychain_slot(account_slot);
        let guard = self.entries.lock().map_err(|_| CommandError {
            code: "KEYSTORE_LOCKED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "内存密钥存储状态异常。".into(),
            recoverable: true,
            next_action: "请重试。".into(),
        })?;
        match guard.get(&slot) {
            Some(payload) => ParsedKeyBundle::decode_from_keychain(payload).map(Some),
            None => Ok(None),
        }
    }

    fn delete(&self, account_slot: &str) -> Result<bool, CommandError> {
        let slot = sanitize_keychain_slot(account_slot);
        let mut guard = self.entries.lock().map_err(|_| CommandError {
            code: "KEYSTORE_LOCKED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "内存密钥存储状态异常。".into(),
            recoverable: true,
            next_action: "请重试。".into(),
        })?;
        Ok(guard.remove(&slot).is_some())
    }
}

/// 端到端完成本地密钥导入、真实按页 SQLCipher 校验并写入指定 [`KeyStore`]。
///
/// # Errors
///
/// 格式非法、数据库文件缺失、密钥不匹配或存储写入失败时返回结构化 [`CommandError`]。
pub fn import_verify_and_store_keys(
    raw_content: &str,
    db_storage: &Path,
    account_slot: &str,
    store: &dyn KeyStore,
    persist_to_store: bool,
) -> Result<(ParsedKeyBundle, KeyVerificationReport), CommandError> {
    let bundle = parse_key_import_content(raw_content)?;
    let report = verify_key_bundle_against_db_storage(&bundle, db_storage)?;
    if persist_to_store {
        store.save(account_slot, &bundle)?;
    }
    Ok((bundle, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xpa_native::fixture::{Fixture, TestDir};

    const SYNTHETIC_KEY_A: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const SYNTHETIC_KEY_B: &str =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const SYNTHETIC_KEY_C: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn probe_timeout_returns_env_unready_within_5_5_seconds_for_default_5s_hang() {
        // 模拟沙箱挂死子进程（休眠 30 秒），验证默认 5 秒超时保护会在 ≤5.5s 内安全返回 env_unready。
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "ping", "-n", "30", "127.0.0.1"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("/bin/sleep");
            c.arg("30");
            c
        };

        let started = Instant::now();
        let res = probe_with_command(
            &mut cmd,
            None,
            Duration::from_millis(DEFAULT_PROBE_TIMEOUT_MS),
        );
        let wall = started.elapsed();

        assert_eq!(res.status, DirectoryProbeStatus::TimedOut);
        assert_eq!(res.readiness_state, RuntimeReadinessState::EnvUnready);
        assert!(res.timed_out);
        assert!(!res.full_disk_access_granted);
        assert!(
            wall <= Duration::from_millis(5_500),
            "timeout probe must return within 5.5s, got {wall:?}"
        );
    }

    #[test]
    fn probe_reports_readable_and_not_found_and_permission_denied() {
        let dir = TestDir::new("xpa-mac-probe");
        let acct = dir.join("wxid_test_0001");
        std::fs::create_dir_all(acct.join("db_storage").join("sns")).unwrap();
        std::fs::write(acct.join("db_storage").join("sns").join("sns.db"), b"stub").unwrap();
        std::fs::create_dir_all(acct.join("Sns").join("Img")).unwrap();

        let ok = probe_directory_with_timeout(&dir, Duration::from_secs(2));
        assert_eq!(ok.status, DirectoryProbeStatus::Readable);
        assert!(ok.data_dir_exists);
        assert!(ok.full_disk_access_granted);
        assert!(!ok.timed_out);
        assert_eq!(ok.account_count, 1);
        assert!(ok.discovered_accounts[0].has_sns_db);
        assert!(ok.discovered_accounts[0].has_sns_img_cache);

        let missing = probe_directory_with_timeout(&dir.join("does_not_exist"), Duration::from_secs(2));
        assert_eq!(missing.status, DirectoryProbeStatus::NotFound);
        assert_eq!(missing.readiness_state, RuntimeReadinessState::EnvUnready);
        assert!(!missing.data_dir_exists);

        // 同步直接验证 Windows 同款独立线程 std::fs::read_dir 探测路径（不依赖系统 locale/cmd 输出）
        let ok_native = probe_directory_via_read_dir(&dir, Duration::from_secs(2));
        assert_eq!(ok_native.status, DirectoryProbeStatus::Readable);
        assert_eq!(ok_native.account_count, 1);
        assert!(ok_native.discovered_accounts[0].has_sns_db);
        assert!(ok_native.discovered_accounts[0].has_sns_img_cache);

        let missing_native =
            probe_directory_via_read_dir(&dir.join("does_not_exist_zh_中文路径"), Duration::from_secs(2));
        assert_eq!(missing_native.status, DirectoryProbeStatus::NotFound);
        assert_eq!(missing_native.readiness_state, RuntimeReadinessState::EnvUnready);
        assert!(!missing_native.data_dir_exists);

        // 模拟 EPERM 输出（不依赖 root/chmod 边界，跨平台稳定）
        #[cfg(windows)]
        let mut eperm_cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo Operation not permitted 1>&2 & exit /B 1"]);
            c
        };
        #[cfg(not(windows))]
        let mut eperm_cmd = {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", "echo 'ls: Operation not permitted' >&2; exit 1"]);
            c
        };
        let denied = probe_with_command(&mut eperm_cmd, None, Duration::from_secs(2));
        assert_eq!(denied.status, DirectoryProbeStatus::PermissionDenied);
        assert_eq!(denied.readiness_state, RuntimeReadinessState::EnvUnready);
        assert!(!denied.full_disk_access_granted);
    }

    #[test]
    fn parses_single_hex_and_per_db_wechat_keys_json_and_rejects_invalid() {
        let single = parse_key_import_content(&format!("  {SYNTHETIC_KEY_A}\n")).unwrap();
        assert_eq!(single.format, KeyImportFormat::SingleMasterKey);
        assert!(single.master_key.is_some());
        assert_eq!(single.key_count(), 1);

        let json_flat = format!(
            r#"{{
                "sns/sns.db": "{SYNTHETIC_KEY_A}",
                "contact\\contact.db": "{SYNTHETIC_KEY_B}",
                "message/message_0.db": {{ "key": "{SYNTHETIC_KEY_C}" }}
            }}"#
        );
        let parsed = parse_key_import_content(&json_flat).unwrap();
        assert_eq!(parsed.format, KeyImportFormat::PerDbJson);
        assert_eq!(parsed.key_count(), 3);
        assert!(parsed.db_keys.contains_key("sns/sns.db"));
        assert!(parsed.db_keys.contains_key("contact/contact.db"));
        assert!(parsed.db_keys.contains_key("message/message_0.db"));

        // 非法密钥格式必须返回 key_missing_or_invalid 且绝不回显原始输入
        let bad_secret = "not_a_valid_key_secret_9999";
        let err = parse_key_import_content(bad_secret).unwrap_err();
        assert_eq!(err.state, RuntimeReadinessState::KeyMissingOrInvalid);
        assert_eq!(err.code, "KEY_INVALID_FORMAT");
        assert!(!err.message.contains(bad_secret));

        let bad_json = r#"{ "sns/sns.db": "zzzz" }"#;
        let err2 = parse_key_import_content(bad_json).unwrap_err();
        assert_eq!(err2.state, RuntimeReadinessState::KeyMissingOrInvalid);
        assert_eq!(err2.code, "KEY_INVALID_FORMAT");
        assert!(!err2.message.contains("zzzz"));

        let empty_err = parse_key_import_content("   ").unwrap_err();
        assert_eq!(empty_err.code, "KEY_MISSING");
        assert_eq!(empty_err.state, RuntimeReadinessState::KeyMissingOrInvalid);
    }

    #[test]
    fn verifies_real_sqlcipher_single_and_per_db_keys_and_rejects_mismatch() {
        let root = TestDir::new("xpa-mac-key-verify");
        let fixture = Fixture::standard(&root);
        let store = InMemoryKeyStore::default();

        // 1. 正确的单主密钥通过真实按页只读 SQLCipher 校验并存入存储
        let (_, report) = import_verify_and_store_keys(
            &fixture.key_hex(),
            &fixture.db_storage(),
            "wxid_test_0001",
            &store,
            true,
        )
        .unwrap();
        assert_eq!(report.format, KeyImportFormat::SingleMasterKey);
        assert!(report.read_only_verified);
        assert!(report.verified_databases.iter().any(|p| p == "sns/sns.db"));
        assert!(store.load("wxid_test_0001").unwrap().is_some());

        // 2. 格式合法但与数据库不匹配的 64 位密钥必须返回 KEY_MISMATCH
        let mismatch = import_verify_and_store_keys(
            SYNTHETIC_KEY_B,
            &fixture.db_storage(),
            "wxid_test_0002",
            &store,
            true,
        )
        .unwrap_err();
        assert_eq!(mismatch.state, RuntimeReadinessState::KeyMissingOrInvalid);
        assert_eq!(mismatch.code, "KEY_MISMATCH");
        assert!(!mismatch.message.contains(SYNTHETIC_KEY_B));
        assert!(store.load("wxid_test_0002").unwrap().is_none());

        // 3. 分库不同密钥 wechat-keys.json 真实核验
        let root_multi = TestDir::new("xpa-mac-multi-key");
        let fx_multi = Fixture::new(&root_multi, "wxid_demo_0001");
        let key_sns = sqlcipher::parse_key(SYNTHETIC_KEY_A).unwrap();
        let key_contact = sqlcipher::parse_key(SYNTHETIC_KEY_B).unwrap();
        let key_msg = sqlcipher::parse_key(SYNTHETIC_KEY_C).unwrap();
        fx_multi.write_encrypted_db_with_key("sns/sns.db", &key_sns, |c| {
            c.execute_batch("create table SnsTimeLine(tid integer primary key, user_name text, content text)")
                .unwrap();
        });
        fx_multi.write_encrypted_db_with_key("contact/contact.db", &key_contact, |c| {
            c.execute_batch("create table contact(id integer primary key, username text)")
                .unwrap();
        });
        fx_multi.write_encrypted_db_with_key("message/message_0.db", &key_msg, |c| {
            c.execute_batch("create table Name2Id(user_name text primary key)")
                .unwrap();
        });

        let multi_json = format!(
            r#"{{
                "sns/sns.db": "{SYNTHETIC_KEY_A}",
                "contact/contact.db": "{SYNTHETIC_KEY_B}",
                "message/message_0.db": "{SYNTHETIC_KEY_C}"
            }}"#
        );
        let (_, multi_report) = import_verify_and_store_keys(
            &multi_json,
            &fx_multi.db_storage(),
            "wxid_demo_0001",
            &store,
            true,
        )
        .unwrap();
        assert_eq!(multi_report.format, KeyImportFormat::PerDbJson);
        assert_eq!(multi_report.verified_databases.len(), 3);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_keychain_roundtrip_in_isolated_temp_keychain() {
        let dir = TestDir::new("xpa-isolated-kc");
        let kc_path = dir.join("isolated.keychain-db");
        let create = Command::new("/usr/bin/security")
            .args(["create-keychain", "-p", "xpa-test-pass"])
            .arg(&kc_path)
            .status()
            .unwrap();
        assert!(create.success(), "isolated test keychain should be created");
        let unlock = Command::new("/usr/bin/security")
            .args(["unlock-keychain", "-p", "xpa-test-pass"])
            .arg(&kc_path)
            .status()
            .unwrap();
        assert!(unlock.success(), "isolated test keychain should unlock");

        let store = MacOsKeychainStore::new("com.xiansuo.private-assistant.test-suite")
            .with_custom_keychain(kc_path);
        let bundle = parse_key_import_content(SYNTHETIC_KEY_A).unwrap();
        store.save("wxid_test_kc", &bundle).unwrap();

        let loaded = store.load("wxid_test_kc").unwrap().unwrap();
        assert_eq!(loaded, bundle);

        assert!(store.delete("wxid_test_kc").unwrap());
        assert!(store.load("wxid_test_kc").unwrap().is_none());
    }
}
