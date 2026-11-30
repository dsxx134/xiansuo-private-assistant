//! 本机凭据加密存储抽象与 Windows Credential Manager 实现。
//!
//! 在 Windows 端使用系统原生 `CredWriteW` / `CredReadW` / `CredDeleteW`（DPAPI 加密，当前用户本机持久化），
//! 不在磁盘上写入任何明文密钥文件；在单元测试与非 Windows 占位环境下提供线程安全的内存后端。

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Result};

/// Windows Credential Manager 通用凭据允许的最大字节数（`CRED_MAX_CREDENTIAL_BLOB_SIZE`）。
pub const MAX_SECRET_BYTES: usize = 5 * 512;

/// 凭据存储后端统一接口。
pub trait CredentialBackend: Send + Sync + fmt::Debug {
    /// 当前凭据存储后端的稳定标识（绝不包含密钥内容）。
    fn backend_name(&self) -> &'static str;

    /// 将密文/敏感字节写入指定 `target` 条目；存在时原地覆盖。
    ///
    /// # Errors
    ///
    /// 目标名为空、数据超长或底层系统凭据库拒绝写入时返回错误。
    fn save(&self, target: &str, secret: &[u8]) -> Result<()>;

    /// 从指定 `target` 读取已保存的敏感字节；不存在时返回 `Ok(None)`。
    ///
    /// # Errors
    ///
    /// 目标名为空或底层系统凭据库读取失败时返回错误。
    fn load(&self, target: &str) -> Result<Option<Vec<u8>>>;

    /// 删除指定 `target` 条目；若条目原本存在并被删除返回 `Ok(true)`，原本不存在返回 `Ok(false)`。
    ///
    /// # Errors
    ///
    /// 目标名为空或底层系统凭据库删除失败时返回错误。
    fn delete(&self, target: &str) -> Result<bool>;

    /// 检查 `target` 是否已有已保存条目（默认按读取存在性判断，不暴露内容）。
    ///
    /// # Errors
    ///
    /// 底层查询失败时返回错误。
    fn has_entry(&self, target: &str) -> Result<bool> {
        Ok(self.load(target)?.is_some())
    }
}

fn validate_target(target: &str) -> Result<&str> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        bail!("credential target name must not be empty");
    }
    if trimmed.len() > 256 {
        bail!("credential target name exceeds 256 bytes");
    }
    Ok(trimmed)
}

/// 线程安全的内存凭据后端（供单元测试、Tauri `MockRuntime` 与非 Windows 端占位使用）。
#[derive(Default)]
pub struct MemoryCredentialStore {
    entries: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MemoryCredentialStore {
    /// 创建一个空的内存凭据存储。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl fmt::Debug for MemoryCredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.lock().map(|guard| guard.len()).unwrap_or(0);
        f.debug_struct("MemoryCredentialStore")
            .field("entry_count", &count)
            .finish_non_exhaustive()
    }
}

impl CredentialBackend for MemoryCredentialStore {
    fn backend_name(&self) -> &'static str {
        "memory_vault"
    }

    fn save(&self, target: &str, secret: &[u8]) -> Result<()> {
        let target = validate_target(target)?;
        if secret.len() > MAX_SECRET_BYTES {
            bail!("credential payload exceeds {MAX_SECRET_BYTES} bytes");
        }
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| anyhow!("credential store lock poisoned"))?;
        guard.insert(target.to_string(), secret.to_vec());
        Ok(())
    }

    fn load(&self, target: &str) -> Result<Option<Vec<u8>>> {
        let target = validate_target(target)?;
        let guard = self
            .entries
            .lock()
            .map_err(|_| anyhow!("credential store lock poisoned"))?;
        Ok(guard.get(target).cloned())
    }

    fn delete(&self, target: &str) -> Result<bool> {
        let target = validate_target(target)?;
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| anyhow!("credential store lock poisoned"))?;
        Ok(guard.remove(target).is_some())
    }
}

/// Windows 原生凭据管理器后端（`CredWriteW` / `CredReadW` / `CredDeleteW`）。
#[cfg(windows)]
#[derive(Clone, Copy, Default)]
pub struct WindowsCredentialStore;

#[cfg(windows)]
impl WindowsCredentialStore {
    /// 创建 Windows Credential Manager 后端句柄。
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[cfg(windows)]
impl fmt::Debug for WindowsCredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsCredentialStore").finish()
    }
}

#[cfg(windows)]
impl CredentialBackend for WindowsCredentialStore {
    fn backend_name(&self) -> &'static str {
        "windows_credential_manager"
    }

    fn save(&self, target: &str, secret: &[u8]) -> Result<()> {
        use windows_sys::Win32::Security::Credentials::{
            CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
        };

        let target = validate_target(target)?;
        if secret.len() > MAX_SECRET_BYTES {
            bail!("credential payload exceeds {MAX_SECRET_BYTES} bytes");
        }
        let blob_size = u32::try_from(secret.len())
            .map_err(|_| anyhow!("credential payload length overflows u32"))?;

        let mut target_wide: Vec<u16> = target.encode_utf16().chain(Some(0)).collect();
        let mut user_wide: Vec<u16> = "xiansuo-private-assistant"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut blob_copy = secret.to_vec();

        let credential = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target_wide.as_mut_ptr(),
            Comment: std::ptr::null_mut(),
            LastWritten: windows_sys::Win32::Foundation::FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            },
            CredentialBlobSize: blob_size,
            CredentialBlob: if blob_copy.is_empty() {
                std::ptr::null_mut()
            } else {
                blob_copy.as_mut_ptr()
            },
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: std::ptr::null_mut(),
            UserName: user_wide.as_mut_ptr(),
        };

        // SAFETY: `credential` 内的指针全部指向本函数栈上存活的缓冲区（`target_wide`、`user_wide`、
        // `blob_copy`），且 `CredentialBlobSize` 精确等于 `blob_copy.len()`；`CredWriteW` 不保留这些指针。
        let ok = unsafe { CredWriteW(&raw const credential, 0) };
        // 用 `write_volatile` + 内存屏障清零临时缓冲区，防止编译器死存储消除导致明文滞留堆内存。
        zeroize_bytes(&mut blob_copy);
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            bail!("CredWriteW failed: {err}");
        }
        Ok(())
    }

    fn load(&self, target: &str) -> Result<Option<Vec<u8>>> {
        use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
        use windows_sys::Win32::Security::Credentials::{
            CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
        };

        struct CredGuard(*mut CREDENTIALW);
        impl Drop for CredGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: `self.0` 由 `CredReadW` 成功分配且尚未释放，这里仅释放一次。
                    unsafe {
                        CredFree(self.0.cast());
                    }
                }
            }
        }

        let target = validate_target(target)?;
        let target_wide: Vec<u16> = target.encode_utf16().chain(Some(0)).collect();
        let mut raw_ptr: *mut CREDENTIALW = std::ptr::null_mut();

        // SAFETY: `target_wide` 以 NUL 结尾且在调用期间有效；`raw_ptr` 是有效输出变量。
        let ok = unsafe { CredReadW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0, &raw mut raw_ptr) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND.cast_signed()) {
                return Ok(None);
            }
            bail!("CredReadW failed: {err}");
        }

        let guard = CredGuard(raw_ptr);
        if guard.0.is_null() {
            return Ok(None);
        }

        // SAFETY: `CredReadW` 成功返回非空 `CREDENTIALW`，生命周期由 `guard` 保护直到函数返回。
        let cred = unsafe { &*guard.0 };
        let len = cred.CredentialBlobSize as usize;
        if len == 0 || cred.CredentialBlob.is_null() {
            return Ok(Some(Vec::new()));
        }
        // SAFETY: `cred.CredentialBlob` 由 Windows 分配，长度为 `cred.CredentialBlobSize` 字节，可读。
        let bytes = unsafe { std::slice::from_raw_parts(cred.CredentialBlob, len) }.to_vec();
        Ok(Some(bytes))
    }

    fn delete(&self, target: &str) -> Result<bool> {
        use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
        use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};

        let target = validate_target(target)?;
        let target_wide: Vec<u16> = target.encode_utf16().chain(Some(0)).collect();

        // SAFETY: `target_wide` 以 NUL 结尾且在调用期间有效。
        let ok = unsafe { CredDeleteW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND.cast_signed()) {
                return Ok(false);
            }
            bail!("CredDeleteW failed: {err}");
        }
        Ok(true)
    }
}

/// 使用 `write_volatile` 与编译器屏障原地清零敏感字节切片，避免死存储消除。
pub fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: `byte` 来自独占可变引用 `&mut [u8]`，指针有效且对齐。
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// 返回当前平台默认的凭据存储后端。
///
/// - Windows：原生 Windows Credential Manager（DPAPI 加密持久化）；
/// - 非 Windows：内存占位后端（macOS Keychain 将在切片 3 接入）。
#[must_use]
pub fn default_credential_store() -> Arc<dyn CredentialBackend> {
    #[cfg(windows)]
    {
        Arc::new(WindowsCredentialStore::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(MemoryCredentialStore::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_roundtrip_and_redacted_debug() {
        let store = MemoryCredentialStore::new();
        assert_eq!(store.backend_name(), "memory_vault");
        assert_eq!(store.load("acct/one").unwrap(), None);
        assert!(!store.has_entry("acct/one").unwrap());

        let secret = b"synthetic-secret-must-not-appear-in-debug";
        store.save("acct/one", secret).unwrap();
        assert!(store.has_entry("acct/one").unwrap());
        assert_eq!(store.load("acct/one").unwrap().as_deref(), Some(secret.as_slice()));

        let debug_text = format!("{store:?}");
        assert!(!debug_text.contains("synthetic-secret"));
        assert!(debug_text.contains("entry_count: 1"));

        assert!(store.delete("acct/one").unwrap());
        assert!(!store.delete("acct/one").unwrap());
        assert_eq!(store.load("acct/one").unwrap(), None);
    }

    #[test]
    fn rejects_empty_target_and_oversized_payload() {
        let store = MemoryCredentialStore::new();
        assert!(store.save("   ", b"ok").is_err());
        assert!(store.load("").is_err());
        assert!(store.delete("").is_err());
        let too_large = vec![0u8; MAX_SECRET_BYTES + 1];
        assert!(store.save("acct/big", &too_large).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_credential_manager_real_roundtrip_and_cleanup() {
        use std::time::{SystemTime, UNIX_EPOCH};

        struct CleanupGuard<'a> {
            store: &'a WindowsCredentialStore,
            target: String,
        }
        impl Drop for CleanupGuard<'_> {
            fn drop(&mut self) {
                let _ = self.store.delete(&self.target);
            }
        }

        let store = WindowsCredentialStore::new();
        assert_eq!(store.backend_name(), "windows_credential_manager");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let target = format!(
            "xiansuo-private-assistant/test/{}-{nanos}",
            std::process::id()
        );
        let _cleanup = CleanupGuard {
            store: &store,
            target: target.clone(),
        };

        assert_eq!(store.load(&target).unwrap(), None);
        assert!(!store.has_entry(&target).unwrap());

        let payload_v1 = br#"{"version":1,"dbKeyHex":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#;
        store.save(&target, payload_v1).unwrap();
        assert!(store.has_entry(&target).unwrap());
        assert_eq!(store.load(&target).unwrap().as_deref(), Some(payload_v1.as_slice()));

        let payload_v2 = br#"{"version":1,"dbKeyHex":"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"}"#;
        store.save(&target, payload_v2).unwrap();
        assert_eq!(store.load(&target).unwrap().as_deref(), Some(payload_v2.as_slice()));

        assert!(store.delete(&target).unwrap());
        assert!(!store.delete(&target).unwrap());
        assert_eq!(store.load(&target).unwrap(), None);
    }
}
