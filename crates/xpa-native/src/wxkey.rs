//! 获取数据库密钥，每个平台各有一份 [`WxKey`] 的实现。
//!
//! 仅保留 MIT 许可的 Windows x64 一次取钥实现；非 Windows 平台返回受控的不支持错误，
//! 由上层引导用户导入本机密钥文件或执行后续合规方案。

use anyhow::Result;

/// 非 Windows 平台上的数据库密钥获取桩：`is_available` 为 `false`。
#[cfg(not(windows))]
#[derive(Clone, Copy, Debug)]
pub struct WxKey;

#[cfg(not(windows))]
impl WxKey {
    /// 这个平台的取钥实现。
    ///
    /// # Errors
    ///
    /// 总是返回 `Ok`。
    pub fn new() -> Result<Self> {
        Ok(Self)
    }

    /// 总是 `false`：非 Windows 平台不通过进程调试提取密钥。
    #[must_use]
    pub fn is_available(&self) -> bool {
        false
    }

    /// 总是失败：非 Windows 平台不支持在线取钥，请导入本地密钥文件。
    ///
    /// # Errors
    ///
    /// 总是返回 [`DbKeyError::Unsupported`]。
    pub fn get_db_key_with_tick(
        &self,
        _pid: u32,
        _timeout: std::time::Duration,
        _on_status: &mut dyn FnMut(&str, i32),
        _on_tick: &mut dyn FnMut(u64),
    ) -> std::result::Result<String, DbKeyError> {
        Err(DbKeyError::Unsupported(
            "database-key extraction is only supported on Windows x64; import a local key file on this platform".into(),
        ))
    }
}

/// Windows 上的数据库密钥获取：通过受控的 Windows 调试 API 在首次登录时一次性捕获密钥。
#[cfg(windows)]
#[derive(Clone, Copy, Debug)]
pub struct WxKey;

#[cfg(windows)]
impl WxKey {
    /// 这个平台的取钥实现。
    ///
    /// # Errors
    ///
    /// 总是返回 `Ok`。
    pub fn new() -> Result<Self> {
        Ok(Self)
    }

    /// 这个构建能否获取密钥：仅 Windows x64 支持。
    #[must_use]
    pub fn is_available(&self) -> bool {
        cfg!(target_arch = "x86_64")
    }

    /// 捕获微信进程 `pid` 的数据库密钥，最多等待 `timeout`，得到 64 个小写十六进制字符的密钥。
    ///
    /// `on_status` 收到每一步的消息和级别（0 为信息，1 为进度，2 为失败时的诊断）；
    /// `on_tick` 在剩余秒数变化时收到剩余的秒数。
    ///
    /// # Errors
    ///
    /// 返回 [`DbKeyError`]：进程无法打开或还没准备好、超时没有得到密钥，或者被中断。
    pub fn get_db_key_with_tick(
        &self,
        pid: u32,
        timeout: std::time::Duration,
        on_status: &mut dyn FnMut(&str, i32),
        on_tick: &mut dyn FnMut(u64),
    ) -> std::result::Result<String, DbKeyError> {
        #[cfg(target_arch = "x86_64")]
        {
            let start = std::time::Instant::now();
            let mut hook = crate::windows_db_key::Hook::start(pid).map_err(|error| {
                let error = error.to_string();
                if error == "interrupted by user" {
                    DbKeyError::Interrupted
                } else if error.contains("ACCESS_DENIED") {
                    DbKeyError::AccessDenied(error)
                } else if error.contains("is not loaded yet") || error.contains("os error 24") {
                    DbKeyError::NotReady(error)
                } else {
                    DbKeyError::Other(error)
                }
            })?;
            on_status(&format!("WeChat version {}", hook.version), 0);
            on_status("Hook installed; log in to WeChat now", 1);
            let mut last_tick = u64::MAX;
            while start.elapsed() < timeout {
                let left = timeout.saturating_sub(start.elapsed()).as_secs();
                if left != last_tick {
                    last_tick = left;
                    on_tick(left);
                }
                if let Some(key) = hook.poll().map_err(|e| {
                    if e.to_string() == "interrupted by user" {
                        DbKeyError::Interrupted
                    } else {
                        DbKeyError::Other(e.to_string())
                    }
                })? {
                    hook.cleanup()
                        .map_err(|e| DbKeyError::Other(e.to_string()))?;
                    on_status("key obtained", 1);
                    return Ok(key);
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            hook.cleanup()
                .map_err(|e| DbKeyError::Other(e.to_string()))?;
            let diagnostics = hook.diagnostics();
            on_status(
                &format!(
                    "Capture diagnostics: {}",
                    serde_json::to_string(&diagnostics).unwrap_or_default()
                ),
                2,
            );
            Err(DbKeyError::Timeout)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (pid, timeout, on_status, on_tick);
            Err(DbKeyError::Unsupported(
                "database-key extraction is only available on Windows x64".into(),
            ))
        }
    }
}

/// 安全中断正在进行中的 Windows 一次取钥，并最多等待 `timeout` 确认调试寄存器恢复且调试器已解除附加。
///
/// 非 Windows x64 平台恒返回 `false`。
#[must_use]
pub fn interrupt_capture_and_wait(timeout: std::time::Duration) -> bool {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        crate::windows_db_key::interrupt_and_wait_timeout(timeout)
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = timeout;
        false
    }
}

/// 没有取得数据库密钥的原因。
#[derive(Debug, PartialEq, Eq)]
pub enum DbKeyError {
    /// 无法打开微信进程（需要管理员权限，或者安全软件阻止了访问）。
    AccessDenied(String),
    /// 超时前没有得到密钥：用户没有登录，或者微信没有用到密钥。
    Timeout,
    /// 运行被中断。
    Interrupted,
    /// 微信刚刚启动，模块还没准备好，无法检查。
    NotReady(String),
    /// 当前平台或版本不支持在线取钥。
    Unsupported(String),
    /// 其他失败。
    Other(String),
}

impl std::fmt::Display for DbKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied(d) => write!(f, "access denied: cannot open the WeChat process: {d}"),
            Self::Timeout => write!(
                f,
                "timed out waiting for the key; log in to WeChat, or restart it, while the command is running"
            ),
            Self::Interrupted => write!(f, "interrupted by user"),
            Self::NotReady(m) | Self::Unsupported(m) | Self::Other(m) => write!(f, "{m}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn db_key_error_display_covers_all_variants() {
        assert!(DbKeyError::AccessDenied("denied".into())
            .to_string()
            .contains("access denied"));
        assert!(DbKeyError::Timeout.to_string().contains("timed out"));
        assert_eq!(DbKeyError::Interrupted.to_string(), "interrupted by user");
        assert_eq!(DbKeyError::NotReady("booting".into()).to_string(), "booting");
        assert_eq!(
            DbKeyError::Unsupported("not supported".into()).to_string(),
            "not supported"
        );
        assert_eq!(DbKeyError::Other("misc".into()).to_string(), "misc");
    }
}
