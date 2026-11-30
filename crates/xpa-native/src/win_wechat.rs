//! Windows 微信安装目录纯磁盘版本探测、数据目录发现与按需进程 PID 查找。
//!
//! 安全边界硬隔离：
//! - **纯磁盘版本检测（[`discover_windows_wechat_install`] / [`inspect_install_dir`]）**：
//!   仅读取只读注册表与磁盘 PE 版本资源（`GetFileVersionInfoW`）或安装目录结构，
//!   **绝不启动微信、绝不枚举或附加任何微信进程**。
//! - **按需进程查找（[`find_running_weixin_pids`]）**：
//!   仅在通过红/黄/绿版本安全门禁且用户显式点击「一次取钥」后才调用，用于将 PID 交给 MIT `windows_db_key`。

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// 微信版本号的纯磁盘来源标识。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionDetectionSource {
    /// 读取微信 4.x 版本目录下 `Weixin.dll` 的 PE 版本资源。
    PeWeixinDll,
    /// 读取安装根目录 `Weixin.exe` 的 PE 版本资源。
    PeWeixinExe,
    /// 读取微信 3.x 安装目录 `WeChat.exe` 或 `WeChatWin.dll` 的 PE 版本资源。
    PeWeChatExe,
    /// 通过安装目录下的版本子目录结构（`a.b.c.d/Weixin.dll` 或 `WeChatWin.dll`）识别。
    InstallDirSubdir,
    /// 未检测到本地微信安装程序。
    NotFound,
}

impl VersionDetectionSource {
    /// 返回稳定机器可读名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeWeixinDll => "pe_weixin_dll",
            Self::PeWeixinExe => "pe_weixin_exe",
            Self::PeWeChatExe => "pe_wechat_exe",
            Self::InstallDirSubdir => "install_dir_subdir",
            Self::NotFound => "not_found",
        }
    }
}

/// 纯磁盘检测得到的 Windows 微信安装与版本信息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsWeChatInstall {
    /// 是否检测到本机微信程序。
    pub installed: bool,
    /// 识别到的版本号（如 `"4.0.3.22"` 或 `"3.9.12.15"`）。
    pub version: Option<String>,
    /// 版本号来源。
    pub source: VersionDetectionSource,
    /// 检测到的安装目录（仅用于内部逻辑，绝不原样写入日志或暴露个人用户名）。
    pub install_dir: Option<PathBuf>,
    /// 检测到的代表性可执行文件/核心库路径。
    pub binary_path: Option<PathBuf>,
    /// 恒为 `false`：纯磁盘版本检定绝不接触任何微信进程。
    pub process_touched: bool,
}

impl WindowsWeChatInstall {
    /// 未检测到本机微信安装的空结果。
    #[must_use]
    pub const fn not_found() -> Self {
        Self {
            installed: false,
            version: None,
            source: VersionDetectionSource::NotFound,
            install_dir: None,
            binary_path: None,
            process_touched: false,
        }
    }
}

/// 解析形如 `a.b[.c[.d]]` 的四段版本号。
#[must_use]
pub fn parse_version_4(raw: &str) -> Option<[u16; 4]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() < 2 || parts.len() > 4 {
        return None;
    }
    let mut out = [0u16; 4];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out[idx] = part.parse::<u16>().ok()?;
    }
    Some(out)
}

/// 将四段版本元组格式化为 `a.b.c.d`。
#[must_use]
pub fn format_version_4(v: [u16; 4]) -> String {
    format!("{}.{}.{}.{}", v[0], v[1], v[2], v[3])
}

/// 读取磁盘上 PE 文件（`.exe` / `.dll`）的 `VS_FIXEDFILEINFO` 版本号（纯磁盘只读，不启动进程）。
///
/// 优先读取 `dwProductVersion`，全 0 时回退至 `dwFileVersion`。
///
/// # Errors
///
/// 文件不存在、非 Windows 平台、缺少版本资源或签名无效时返回错误。
#[cfg(windows)]
pub fn read_pe_file_version(path: &Path) -> Result<[u16; 4]> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
    };

    if !path.is_file() {
        bail!("PE file does not exist");
    }

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut handle = 0u32;
    // SAFETY: `wide` 以 NUL 结尾并在整个调用期间有效；`handle` 是栈上输出变量。
    let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), &raw mut handle) };
    if size == 0 {
        let err = std::io::Error::last_os_error();
        bail!("GetFileVersionInfoSizeW failed: {err}");
    }

    let mut buffer = vec![0u32; (size as usize).div_ceil(4)];
    // SAFETY: `buffer` 至少包含 `size` 字节，4 字节对齐；`wide` 以 NUL 结尾。
    let ok = unsafe { GetFileVersionInfoW(wide.as_ptr(), 0, size, buffer.as_mut_ptr().cast()) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        bail!("GetFileVersionInfoW failed: {err}");
    }

    let mut value_ptr = std::ptr::null_mut();
    let mut value_len = 0u32;
    let root_block = [u16::from(b'\\'), 0];
    // SAFETY: `buffer` 保存刚读出的版本资源，`root_block` 以 NUL 结尾，输出指针均为有效局部变量。
    let queried = unsafe {
        VerQueryValueW(
            buffer.as_ptr().cast(),
            root_block.as_ptr(),
            &raw mut value_ptr,
            &raw mut value_len,
        )
    };
    if queried == 0
        || (value_len as usize) < size_of::<VS_FIXEDFILEINFO>()
        || value_ptr.is_null()
    {
        bail!("PE file lacks valid VS_FIXEDFILEINFO resource");
    }

    // SAFETY: `value_ptr` 指向存活的 `buffer` 内部，且长度已校验 >= `size_of::<VS_FIXEDFILEINFO>()`。
    let info = unsafe { std::ptr::read_unaligned(value_ptr.cast::<VS_FIXEDFILEINFO>()) };
    if info.dwSignature != 0xfeef_04bd {
        bail!("invalid VS_FIXEDFILEINFO signature");
    }

    let product = [
        (info.dwProductVersionMS >> 16) as u16,
        (info.dwProductVersionMS & 0xffff) as u16,
        (info.dwProductVersionLS >> 16) as u16,
        (info.dwProductVersionLS & 0xffff) as u16,
    ];
    if product != [0, 0, 0, 0] {
        return Ok(product);
    }

    let file = [
        (info.dwFileVersionMS >> 16) as u16,
        (info.dwFileVersionMS & 0xffff) as u16,
        (info.dwFileVersionLS >> 16) as u16,
        (info.dwFileVersionLS & 0xffff) as u16,
    ];
    if file != [0, 0, 0, 0] {
        return Ok(file);
    }

    bail!("PE version resource has all-zero version fields")
}

/// 非 Windows 平台上不支持 Win32 PE 版本资源读取。
///
/// # Errors
///
/// 总是返回平台不支持错误。
#[cfg(not(windows))]
pub fn read_pe_file_version(_path: &Path) -> Result<[u16; 4]> {
    bail!("Win32 PE version query is only available on Windows")
}

/// 检查给定路径（安装目录或可执行文件本身）并纯磁盘解析微信版本，绝不接触微信进程。
#[must_use]
pub fn inspect_install_dir(path: &Path) -> WindowsWeChatInstall {
    if !path.exists() {
        return WindowsWeChatInstall::not_found();
    }

    // 若用户直接指向 Weixin.exe / Weixin.dll / WeChat.exe，直接读其版本并向上回退到所在目录。
    if path.is_file() {
        let name_lower = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let parent_dir = path.parent().map(Path::to_path_buf);
        if let Ok(ver) = read_pe_file_version(path) {
            let source = if name_lower == "weixin.dll" {
                VersionDetectionSource::PeWeixinDll
            } else if name_lower == "weixin.exe" {
                VersionDetectionSource::PeWeixinExe
            } else {
                VersionDetectionSource::PeWeChatExe
            };
            return WindowsWeChatInstall {
                installed: true,
                version: Some(format_version_4(ver)),
                source,
                install_dir: parent_dir,
                binary_path: Some(path.to_path_buf()),
                process_touched: false,
            };
        }
        if let Some(dir) = parent_dir {
            return inspect_install_dir(&dir);
        }
        return WindowsWeChatInstall::not_found();
    }

    if !path.is_dir() {
        return WindowsWeChatInstall::not_found();
    }

    // 1. 优先扫描微信 4.x 版本子目录 `<install>/<a.b.c.d>/Weixin.dll`（按版本号从高到低取最新）。
    if let Some(found) = inspect_versioned_subdirs(path, "Weixin.dll", VersionDetectionSource::PeWeixinDll) {
        return found;
    }

    // 2. 检查根目录 `Weixin.dll` 或 `Weixin.exe`。
    let weixin_dll = path.join("Weixin.dll");
    if weixin_dll.is_file() {
        let ver = read_pe_file_version(&weixin_dll).ok().map(format_version_4);
        return WindowsWeChatInstall {
            installed: true,
            version: ver,
            source: VersionDetectionSource::PeWeixinDll,
            install_dir: Some(path.to_path_buf()),
            binary_path: Some(weixin_dll),
            process_touched: false,
        };
    }

    let weixin_exe = path.join("Weixin.exe");
    if weixin_exe.is_file() {
        let ver = read_pe_file_version(&weixin_exe).ok().map(format_version_4);
        return WindowsWeChatInstall {
            installed: true,
            version: ver,
            source: VersionDetectionSource::PeWeixinExe,
            install_dir: Some(path.to_path_buf()),
            binary_path: Some(weixin_exe),
            process_touched: false,
        };
    }

    // 3. 检测微信 3.x（`[3.x.y.z]/WeChatWin.dll` 或 `3.x.y.z/WeChatWin.dll` 或 `WeChat.exe`）以便触发红灯拦截。
    if let Some(found) =
        inspect_versioned_subdirs(path, "WeChatWin.dll", VersionDetectionSource::PeWeChatExe)
    {
        return found;
    }

    let wechat_exe = path.join("WeChat.exe");
    if wechat_exe.is_file() {
        let ver = read_pe_file_version(&wechat_exe).ok().map(format_version_4);
        return WindowsWeChatInstall {
            installed: true,
            version: ver,
            source: VersionDetectionSource::PeWeChatExe,
            install_dir: Some(path.to_path_buf()),
            binary_path: Some(wechat_exe),
            process_touched: false,
        };
    }

    WindowsWeChatInstall::not_found()
}

fn inspect_versioned_subdirs(
    install_dir: &Path,
    binary_name: &str,
    pe_source: VersionDetectionSource,
) -> Option<WindowsWeChatInstall> {
    let entries = std::fs::read_dir(install_dir).ok()?;
    let mut candidates: Vec<([u16; 4], PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let dir_name = entry.file_name();
        let raw = dir_name.to_string_lossy();
        // 微信 3.x 常见 `[3.9.12.15]` 带方括号目录名，微信 4.x 为 `4.0.3.22`。
        let stripped = raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&raw);
        let Some(ver) = parse_version_4(stripped) else {
            continue;
        };
        let bin_path = entry.path().join(binary_name);
        if bin_path.is_file() {
            candidates.push((ver, bin_path));
        }
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    let (subdir_ver, bin_path) = candidates.into_iter().next()?;
    if let Ok(pe_ver) = read_pe_file_version(&bin_path) {
        return Some(WindowsWeChatInstall {
            installed: true,
            version: Some(format_version_4(pe_ver)),
            source: pe_source,
            install_dir: Some(install_dir.to_path_buf()),
            binary_path: Some(bin_path),
            process_touched: false,
        });
    }
    Some(WindowsWeChatInstall {
        installed: true,
        version: Some(format_version_4(subdir_ver)),
        source: VersionDetectionSource::InstallDirSubdir,
        install_dir: Some(install_dir.to_path_buf()),
        binary_path: Some(bin_path),
        process_touched: false,
    })
}

/// 纯磁盘探测本机 Windows 微信安装与版本号（若传入 `install_dir_override` 则仅检测该路径）。
#[must_use]
pub fn discover_windows_wechat_install(install_dir_override: Option<&Path>) -> WindowsWeChatInstall {
    if let Some(dir) = install_dir_override {
        return inspect_install_dir(dir);
    }

    #[cfg(windows)]
    {
        for candidate in windows_wechat_4x_install_candidates() {
            let probe = inspect_install_dir(&candidate);
            if probe.installed {
                return probe;
            }
        }
        // 未检测到 4.x 时再探测 3.x 安装目录，确保老版本进入红灯拦截而非误报未安装。
        for candidate in windows_wechat_3x_install_candidates() {
            let probe = inspect_install_dir(&candidate);
            if probe.installed {
                return probe;
            }
        }
    }

    WindowsWeChatInstall::not_found()
}

/// 纯磁盘探测本机 Windows 微信 4.x `xwechat_files` 数据根目录。
///
/// 当存在多个候选目录（如默认 `Documents\xwechat_files` 与自定义盘符 `<盘符>:\xwechat_files`）时，
/// 优先返回包含至少一个有效账号 `db_storage/session/session.db` 的目录，再回退到首个已存在的目录。
#[must_use]
pub fn discover_windows_data_root(data_dir_override: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = data_dir_override {
        return dir.is_dir().then(|| dir.to_path_buf());
    }

    #[cfg(windows)]
    {
        let candidates = windows_data_root_candidates();
        if let Some(with_accounts) = candidates
            .iter()
            .find(|dir| dir.is_dir() && dir_has_any_account_session_db(dir))
        {
            return Some(with_accounts.clone());
        }
        if let Some(existing) = candidates.into_iter().find(|dir| dir.is_dir()) {
            return Some(existing);
        }
    }

    None
}

/// `Weixin.exe` 进程快照条目（仅用于通过版本门禁后的按需主进程定位）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WeixinProcessCandidate {
    /// 进程 ID。
    pub pid: u32,
    /// 父进程 ID（用于区分根 `Weixin.exe` 与其渲染/辅助子进程）。
    pub parent_pid: u32,
}

/// 将 `Weixin.exe` 进程列表按「根进程优先、子进程在后、同级按 PID 升序」排序并去重。
///
/// Windows 复用 PID 时，子进程 PID 可能小于父进程 PID；通过 `parent_pid` 排除父进程同为
/// `Weixin.exe` 的子进程，可避免盲选最小 PID 误挂辅助子进程。
#[must_use]
pub fn sort_weixin_process_candidates(candidates: &[WeixinProcessCandidate]) -> Vec<u32> {
    use std::collections::HashSet;

    let all_pids: HashSet<u32> = candidates.iter().map(|c| c.pid).collect();
    let mut ordered: Vec<(bool, u32)> = candidates
        .iter()
        .filter(|c| c.pid > 0)
        .map(|c| {
            let is_child_weixin = all_pids.contains(&c.parent_pid) && c.parent_pid != c.pid;
            (is_child_weixin, c.pid)
        })
        .collect();
    ordered.sort_unstable();
    let mut out = Vec::with_capacity(ordered.len());
    for (_is_child, pid) in ordered {
        if !out.contains(&pid) {
            out.push(pid);
        }
    }
    out
}

/// 按需查找当前正在运行的 Windows 微信 4.x（`Weixin.exe`）进程 PID 列表（根进程排在子进程之前）。
///
/// 仅允许在通过红/黄/绿安全版本门禁且用户显式确认「一次取钥」后调用；
/// 版本检定与离线只读查询绝不可调用本函数。
///
/// # Errors
///
/// Windows 进程快照调用失败时返回错误。
#[cfg(windows)]
pub fn find_running_weixin_pids() -> Result<Vec<u32>> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    struct SnapGuard(HANDLE);
    impl Drop for SnapGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: 句柄由 `CreateToolhelp32Snapshot` 返回且仅在此处关闭一次。
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    // SAFETY: 仅请求只读进程列表快照，不打开也不附加任何目标进程。
    let snapshot = SnapGuard(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) });
    if snapshot.0 == INVALID_HANDLE_VALUE {
        let err = std::io::Error::last_os_error();
        bail!("CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) failed: {err}");
    }

    #[expect(clippy::cast_possible_truncation, reason = "PROCESSENTRY32W 结构体大小远小于 u32::MAX")]
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    let mut candidates = Vec::new();
    // SAFETY: `entry.dwSize` 已初始化，`snapshot.0` 为有效句柄。
    let mut has_next = unsafe { Process32FirstW(snapshot.0, &raw mut entry) } != 0;
    while has_next {
        let end = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
        if name.eq_ignore_ascii_case("Weixin.exe") {
            candidates.push(WeixinProcessCandidate {
                pid: entry.th32ProcessID,
                parent_pid: entry.th32ParentProcessID,
            });
        }
        // SAFETY: `entry.dwSize` 保持不变，`snapshot.0` 仍有效。
        has_next = unsafe { Process32NextW(snapshot.0, &raw mut entry) } != 0;
    }

    Ok(sort_weixin_process_candidates(&candidates))
}

/// 非 Windows 平台占位实现：返回空列表。
///
/// # Errors
///
/// 总是返回 `Ok(Vec::new())`。
#[cfg(not(windows))]
pub fn find_running_weixin_pids() -> Result<Vec<u32>> {
    Ok(Vec::new())
}

#[cfg(windows)]
fn read_registry_string(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    value_name: &str,
    extra_flags: u32,
) -> Option<String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    struct KeyGuard(HKEY);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: 句柄由 `RegOpenKeyExW` 成功打开且仅关闭一次。
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    let subkey_wide: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let value_wide: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();

    // SAFETY: 只读打开注册表键；`subkey_wide` 以 NUL 结尾，`hkey` 是有效输出指针。
    let open_status = unsafe {
        RegOpenKeyExW(
            root,
            subkey_wide.as_ptr(),
            0,
            KEY_READ | extra_flags,
            &raw mut hkey,
        )
    };
    if open_status != 0 || hkey.is_null() {
        return None;
    }
    let guard = KeyGuard(hkey);

    let mut reg_type = 0u32;
    let mut byte_len = 0u32;
    // SAFETY: 首次查询长度，传入空缓冲区指针合法。
    let size_status = unsafe {
        RegQueryValueExW(
            guard.0,
            value_wide.as_ptr(),
            std::ptr::null(),
            &raw mut reg_type,
            std::ptr::null_mut(),
            &raw mut byte_len,
        )
    };
    if size_status != 0 || byte_len == 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return None;
    }

    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    let mut actual_bytes = byte_len;
    // SAFETY: `buf` 至少包含 `byte_len` 字节，由 `RegQueryValueExW` 写入 UTF-16 字符串。
    let read_status = unsafe {
        RegQueryValueExW(
            guard.0,
            value_wide.as_ptr(),
            std::ptr::null(),
            &raw mut reg_type,
            buf.as_mut_ptr().cast(),
            &raw mut actual_bytes,
        )
    };
    if read_status != 0 {
        return None;
    }

    let units = (actual_bytes as usize / 2).min(buf.len());
    let slice = &buf[..units];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let text = String::from_utf16_lossy(&slice[..end]).trim().to_string();
    (!text.is_empty()).then_some(text)
}

#[cfg(windows)]
fn normalize_install_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    // 处理 Uninstall DisplayIcon 形如 `...\Weixin.exe,0`
    let cleaned = trimmed.split(',').next().unwrap_or(trimmed).trim().trim_matches('"');
    let path = PathBuf::from(cleaned);
    if path.is_file() {
        path.parent().map(Path::to_path_buf)
    } else {
        Some(path)
    }
}

#[cfg(windows)]
fn windows_wechat_4x_install_candidates() -> Vec<PathBuf> {
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };

    let mut dirs = Vec::new();
    let reg_queries = [
        (HKEY_CURRENT_USER, r"Software\Tencent\Weixin", "InstallPath", 0),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Tencent\Weixin",
            "InstallPath",
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Tencent\Weixin",
            "InstallPath",
            KEY_WOW64_32KEY,
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Weixin",
            "InstallLocation",
            0,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Weixin",
            "InstallLocation",
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Weixin",
            "InstallLocation",
            KEY_WOW64_32KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Weixin",
            "DisplayIcon",
            KEY_WOW64_64KEY,
        ),
    ];

    for (root, subkey, value, flags) in reg_queries {
        if let Some(raw) = read_registry_string(root, subkey, value, flags) {
            if let Some(path) = normalize_install_path(&raw) {
                if !dirs.contains(&path) {
                    dirs.push(path);
                }
            }
        }
    }

    for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        if let Some(base) = std::env::var_os(env_key) {
            let candidate = PathBuf::from(base).join("Tencent").join("Weixin");
            if !dirs.contains(&candidate) {
                dirs.push(candidate);
            }
        }
    }

    dirs
}

#[cfg(windows)]
fn windows_wechat_3x_install_candidates() -> Vec<PathBuf> {
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };

    let mut dirs = Vec::new();
    let reg_queries = [
        (HKEY_CURRENT_USER, r"Software\Tencent\WeChat", "InstallPath", 0),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Tencent\WeChat",
            "InstallPath",
            KEY_WOW64_32KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Tencent\WeChat",
            "InstallPath",
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WeChat",
            "InstallLocation",
            KEY_WOW64_32KEY,
        ),
    ];

    for (root, subkey, value, flags) in reg_queries {
        if let Some(raw) = read_registry_string(root, subkey, value, flags) {
            if let Some(path) = normalize_install_path(&raw) {
                if !dirs.contains(&path) {
                    dirs.push(path);
                }
            }
        }
    }

    for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(base) = std::env::var_os(env_key) {
            let candidate = PathBuf::from(base).join("Tencent").join("WeChat");
            if !dirs.contains(&candidate) {
                dirs.push(candidate);
            }
        }
    }

    dirs
}

#[cfg(any(test, windows))]
fn expand_userprofile_prefix(raw: &str, userprofile: Option<&Path>) -> Option<PathBuf> {
    const TOKEN: &str = "%USERPROFILE%";
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed
        .get(..TOKEN.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(TOKEN))
    {
        let rest = trimmed[TOKEN.len()..].trim_start_matches(['\\', '/']);
        return userprofile.map(|profile| {
            let mut base = profile.to_path_buf();
            if !rest.is_empty() {
                base.push(rest);
            }
            base
        });
    }
    Some(PathBuf::from(trimmed))
}

#[cfg(windows)]
fn windows_documents_dir() -> Option<PathBuf> {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    let userprofile = std::env::var_os("USERPROFILE").map(PathBuf::from);
    if let Some(raw) = read_registry_string(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        "Personal",
        0,
    ) {
        if let Some(dir) =
            expand_userprofile_prefix(&raw, userprofile.as_deref()).filter(|p| p.is_dir())
        {
            return Some(dir);
        }
    }

    userprofile.map(|p| p.join("Documents"))
}

/// 将微信配置文件（`<hash>.ini` / `global_config`）或注册表保存路径规范化为 `xwechat_files` 目录路径。
///
/// 支持四种真实形态：
/// 1. `MyDocument:` → `<docs>\xwechat_files`
/// 2. 盘符根目录（如 `D:\` / `D:/` / `D:`）→ `D:\xwechat_files`
/// 3. 自定义父目录（如 `D:\WeChatData`）→ `D:\WeChatData\xwechat_files`
/// 4. 已指向 `xwechat_files`（如 `D:\WeChatData\xwechat_files`）→ 原样返回
#[cfg(any(test, windows))]
fn resolve_save_path_to_xwechat_files_with_docs(
    raw: &str,
    docs_dir: Option<&Path>,
) -> Option<PathBuf> {
    let trimmed = raw
        .trim()
        .trim_start_matches('\u{feff}')
        .trim_matches(['"', '\'', ';', ',']);
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("MyDocument:") {
        return docs_dir.map(|d| d.join("xwechat_files"));
    }

    let bytes = trimmed.as_bytes();
    // 兼容仅写盘符根目录 `D:` / `D:\` / `D:/`
    let normalized = if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        format!("{trimmed}\\")
    } else {
        trimmed.to_string()
    };

    let without_trailing = normalized.trim_end_matches(['\\', '/']);
    let last_segment = without_trailing
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("");
    if last_segment.eq_ignore_ascii_case("xwechat_files") {
        return Some(PathBuf::from(without_trailing));
    }

    // 跨平台安全拼接 Windows 风格路径与当前平台路径
    if without_trailing.len() == 2
        && without_trailing.as_bytes()[0].is_ascii_alphabetic()
        && without_trailing.as_bytes()[1] == b':'
    {
        return Some(PathBuf::from(format!("{without_trailing}\\xwechat_files")));
    }

    if normalized.contains('\\') && !normalized.contains('/') {
        Some(PathBuf::from(format!("{without_trailing}\\xwechat_files")))
    } else {
        Some(PathBuf::from(without_trailing).join("xwechat_files"))
    }
}

/// 从微信 4.1.x `%APPDATA%\Tencent\xwechat\config\*.ini`（或 `All Users\config\*`）纯文本配置解析路径。
#[cfg(any(test, windows))]
fn extract_paths_from_ini_text(text: &str, docs_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('[') || line.starts_with('#') || line.starts_with(';')
        {
            continue;
        }
        // 既兼容整行纯路径（真实微信 4.1.x `<32位哈希>.ini` 格式），也兼容 `key=value` 形式
        let candidate = match line.split_once('=') {
            Some((_k, v)) => v.trim(),
            None => line,
        };
        let is_mydoc = candidate.eq_ignore_ascii_case("MyDocument:");
        let is_drive_path = candidate.len() >= 2
            && candidate.as_bytes()[0].is_ascii_alphabetic()
            && candidate.as_bytes()[1] == b':';
        if !is_mydoc && !is_drive_path {
            continue;
        }
        if let Some(resolved) = resolve_save_path_to_xwechat_files_with_docs(candidate, docs_dir) {
            if !out.contains(&resolved) {
                out.push(resolved);
            }
        }
    }
    out
}

#[cfg(any(test, windows))]
fn collect_paths_from_xwechat_config_dir(
    config_dir: &Path,
    docs_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(config_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|ft| ft.is_file()))
        .map(|e| e.path())
        .collect();
    files.sort();

    let mut out = Vec::new();
    for file in files {
        let name_lower = file
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let Ok(bytes) = std::fs::read(&file) else {
            continue;
        };
        if name_lower.ends_with(".ini") || name_lower.ends_with(".data") {
            let text = String::from_utf8_lossy(&bytes);
            for path in extract_paths_from_ini_text(&text, docs_dir) {
                if !out.contains(&path) {
                    out.push(path);
                }
            }
        }
        if let Some(path) = extract_path_from_global_config(&bytes, docs_dir) {
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

#[cfg(windows)]
fn dir_has_any_account_session_db(root: &Path) -> bool {
    if root.join("db_storage").join("session").join("session.db").is_file() {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    entries.flatten().any(|entry| {
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            return false;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.starts_with('.') || matches!(name.as_str(), "all_users" | "wmpf" | "backup" | "applet")
        {
            return false;
        }
        entry
            .path()
            .join("db_storage")
            .join("session")
            .join("session.db")
            .is_file()
    })
}

#[cfg(windows)]
fn windows_data_root_candidates() -> Vec<PathBuf> {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    let docs_dir = windows_documents_dir();
    let mut dirs = Vec::new();
    let mut push_unique = |path: PathBuf| {
        if !dirs.contains(&path) {
            dirs.push(path);
        }
    };

    // 1. 扫描 `%APPDATA%\Tencent\xwechat\config\*.ini`、`global_config` 与 `All Users\config\*`
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let tencent = PathBuf::from(appdata).join("Tencent");
        for cfg_dir in [
            tencent.join("xwechat").join("config"),
            tencent.join("xwechat").join("All Users").join("config"),
            tencent.join("WeChat").join("All Users").join("config"),
        ] {
            for path in collect_paths_from_xwechat_config_dir(&cfg_dir, docs_dir.as_deref()) {
                push_unique(path);
            }
        }
    }

    // 2. 只读注册表 `FileSavePath` 与 `OldFileSavePath` 兜底
    for (subkey, value) in [
        (r"Software\Tencent\Weixin", "FileSavePath"),
        (r"Software\Tencent\Weixin", "OldFileSavePath"),
        (r"Software\Tencent\WeChat", "FileSavePath"),
    ] {
        if let Some(raw) = read_registry_string(HKEY_CURRENT_USER, subkey, value, 0) {
            if let Some(path) =
                resolve_save_path_to_xwechat_files_with_docs(&raw, docs_dir.as_deref())
            {
                push_unique(path);
            }
        }
    }

    // 3. 默认 `Documents\xwechat_files`
    if let Some(docs) = docs_dir {
        push_unique(docs.join("xwechat_files"));
    }

    dirs
}

/// 从微信 4.x `global_config` 二进制/文本中提取自定义 `xwechat_files` 目录路径（若存在）。
///
/// 兼容 protobuf 长度前缀落在可打印 ASCII 字符范围内（如 `#D:\WeChatData\xwechat_files`）的情形。
#[cfg(any(test, windows))]
fn extract_path_from_global_config(bytes: &[u8], docs_dir: Option<&Path>) -> Option<PathBuf> {
    let text = String::from_utf8_lossy(bytes);
    for token in text.split(|c: char| c.is_control() || c == '\0') {
        let trimmed = token.trim();
        let raw_bytes = trimmed.as_bytes();
        if raw_bytes.len() < 3 {
            continue;
        }
        // 在可打印片段内定位形如 `X:\` 或 `X:/` 的盘符起点。
        let mut idx = 0;
        while idx + 2 < raw_bytes.len() {
            if raw_bytes[idx].is_ascii_alphabetic()
                && raw_bytes[idx + 1] == b':'
                && (raw_bytes[idx + 2] == b'\\' || raw_bytes[idx + 2] == b'/')
            {
                let candidate_str = trimmed[idx..].trim_end_matches(['"', '\'', ';', ',']);
                if let Some(resolved) =
                    resolve_save_path_to_xwechat_files_with_docs(candidate_str, docs_dir)
                {
                    return Some(resolved);
                }
                break;
            }
            idx += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::TestDir;

    #[test]
    fn parses_version_tuples_and_formats() {
        assert_eq!(parse_version_4("4.0.3.22"), Some([4, 0, 3, 22]));
        assert_eq!(parse_version_4("4.1"), Some([4, 1, 0, 0]));
        assert_eq!(parse_version_4("3.9.12"), Some([3, 9, 12, 0]));
        assert_eq!(parse_version_4("4.0.3.22.1"), None);
        assert_eq!(parse_version_4("abc"), None);
        assert_eq!(format_version_4([4, 0, 3, 22]), "4.0.3.22");
    }

    #[test]
    fn inspects_4x_and_3x_install_directories_purely_from_disk() {
        let dir = TestDir::new("xpa-win-install");

        // 空目录 -> 未安装
        let empty = inspect_install_dir(&dir);
        assert!(!empty.installed);
        assert_eq!(empty.version, None);
        assert_eq!(empty.source, VersionDetectionSource::NotFound);
        assert!(!empty.process_touched);

        // 存在多个 4.x 版本目录时选最高版本号
        std::fs::create_dir_all(dir.join("4.0.1.10")).unwrap();
        std::fs::write(dir.join("4.0.1.10/Weixin.dll"), b"synthetic").unwrap();
        std::fs::create_dir_all(dir.join("4.0.3.22")).unwrap();
        std::fs::write(dir.join("4.0.3.22/Weixin.dll"), b"synthetic").unwrap();

        let probe_4x = inspect_install_dir(&dir);
        assert!(probe_4x.installed);
        assert_eq!(probe_4x.version.as_deref(), Some("4.0.3.22"));
        assert!(!probe_4x.process_touched);

        // 微信 3.x 方括号子目录识别
        let dir_3x = TestDir::new("xpa-win-install-3x");
        std::fs::create_dir_all(dir_3x.join("[3.9.12.15]")).unwrap();
        std::fs::write(dir_3x.join("[3.9.12.15]/WeChatWin.dll"), b"synthetic").unwrap();

        let probe_3x = inspect_install_dir(&dir_3x);
        assert!(probe_3x.installed);
        assert_eq!(probe_3x.version.as_deref(), Some("3.9.12.15"));
        assert!(!probe_3x.process_touched);
    }

    #[test]
    fn extracts_custom_xwechat_files_path_from_global_config_and_ini_files() {
        let docs = PathBuf::from("/Users/test/Documents");

        let payload = b"\x00\x01D:\\WeChatData\\xwechat_files\x00\x02";
        let extracted = extract_path_from_global_config(payload, Some(&docs)).unwrap();
        assert_eq!(extracted, PathBuf::from(r"D:\WeChatData\xwechat_files"));

        // protobuf 长度字节恰好为可打印 ASCII（如 `#` = 0x23）时同样能准确切出盘符起点
        let prefixed = b"\x0a#D:\\WeChatCustom\\xwechat_files\x10\x01";
        let extracted_prefixed = extract_path_from_global_config(prefixed, Some(&docs)).unwrap();
        assert_eq!(
            extracted_prefixed,
            PathBuf::from(r"D:\WeChatCustom\xwechat_files")
        );

        // 覆盖 4.1.x `<32位哈希>.ini` 四种形态：盘符根目录、子目录、直接写 xwechat_files、MyDocument:
        assert_eq!(
            extract_paths_from_ini_text("D:\\\n", Some(&docs)),
            vec![PathBuf::from(r"D:\xwechat_files")]
        );
        assert_eq!(
            extract_paths_from_ini_text("D:\\WeChatData\n", Some(&docs)),
            vec![PathBuf::from(r"D:\WeChatData\xwechat_files")]
        );
        assert_eq!(
            extract_paths_from_ini_text("D:\\WeChatData\\xwechat_files\n", Some(&docs)),
            vec![PathBuf::from(r"D:\WeChatData\xwechat_files")]
        );
        assert_eq!(
            extract_paths_from_ini_text("MyDocument:\n", Some(&docs)),
            vec![docs.join("xwechat_files")]
        );

        // 目录扫描测试：读取 `<32位哈希>.ini`
        let cfg_dir = TestDir::new("xpa-xwechat-cfg");
        std::fs::write(
            cfg_dir.join("0123456789abcdef0123456789abcdef.ini"),
            "E:\\\r\n",
        )
        .unwrap();
        let scanned = collect_paths_from_xwechat_config_dir(&cfg_dir, Some(&docs));
        assert_eq!(scanned, vec![PathBuf::from(r"E:\xwechat_files")]);

        // `%USERPROFILE%` 展开大小写不敏感
        let expanded = expand_userprofile_prefix(
            "%userprofile%\\Documents",
            Some(Path::new("/Users/test")),
        )
        .unwrap();
        assert_eq!(expanded, PathBuf::from("/Users/test").join("Documents"));
    }

    #[test]
    fn expand_userprofile_prefix_is_utf8_safe_for_chinese_paths() {
        let profile = Path::new("/Users/test");
        let cn_profile = Path::new(r"D:\用户目录\张三");

        // 字节 13 恰好落在「档」「三」等 UTF-8 多字节字符中间，必须原样返回且不 panic
        let cn_docs = r"D:\我的文档";
        assert!(!cn_docs.is_char_boundary(13));
        assert_eq!(
            expand_userprofile_prefix(cn_docs, Some(profile)),
            Some(PathBuf::from(cn_docs))
        );

        let cn_user_docs = ["C:", "Users", "张三", "Documents"].join("\\");
        assert!(!cn_user_docs.is_char_boundary(13));
        assert_eq!(
            expand_userprofile_prefix(&cn_user_docs, Some(profile)),
            Some(PathBuf::from(&cn_user_docs))
        );

        assert_eq!(
            expand_userprofile_prefix(r"D:\文", Some(profile)),
            Some(PathBuf::from(r"D:\文"))
        );

        // 大小写不敏感的 `%USERPROFILE%` 展开与中文用户/子路径兼容
        assert_eq!(
            expand_userprofile_prefix(r"%userprofile%\Documents", Some(profile)),
            Some(profile.join("Documents"))
        );
        assert_eq!(
            expand_userprofile_prefix(r"%USERPROFILE%\我的文档", Some(cn_profile)),
            Some(cn_profile.join("我的文档"))
        );
        assert_eq!(
            expand_userprofile_prefix("%USERPROFILE%", Some(cn_profile)),
            Some(cn_profile.to_path_buf())
        );
    }

    #[test]
    fn sorts_root_weixin_process_before_child_even_when_child_pid_is_smaller() {
        let candidates = [
            // 子进程复用了更小的 PID 1200，父进程是 4800
            WeixinProcessCandidate {
                pid: 1200,
                parent_pid: 4800,
            },
            // 另一个子进程 5200
            WeixinProcessCandidate {
                pid: 5200,
                parent_pid: 4800,
            },
            // 根进程 4800，其父进程为 explorer.exe（900）
            WeixinProcessCandidate {
                pid: 4800,
                parent_pid: 900,
            },
        ];
        let ordered = sort_weixin_process_candidates(&candidates);
        assert_eq!(ordered, vec![4800, 1200, 5200]);
    }

    #[cfg(windows)]
    #[test]
    fn reads_real_pe_version_from_windows_system_binary() {
        let sys_root = std::env::var_os("SystemRoot").expect("SystemRoot env var exists on Windows");
        let kernel32 = PathBuf::from(sys_root).join("System32").join("kernel32.dll");
        let version = read_pe_file_version(&kernel32).expect("kernel32.dll has PE version");
        assert!(version[0] >= 10, "unexpected Windows kernel32 major version: {version:?}");
    }
}
