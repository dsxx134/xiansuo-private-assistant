//! 线索 AI 私域助手 Tauri 2 桌面宿主层。
//!
//! 封装 `xpa-core` 与 `xpa-native` 的纯只读能力、四态运行契约以及 macOS 端洁净接入能力
//! （5 秒防挂死目录探测、一键打开完全磁盘访问权限、多形态本地密钥导入与 Keychain 持久化、
//! 朋友圈双通道原图还原与已删重发残影去重），向前端提供类型化 IPC 命令。

use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::Manager;
use xpa_core::macos_access::{InMemoryKeyStore, KeyImportFormat};
use xpa_core::sns_media::SnsMediaSource;
use xpa_core::state::RuntimeReadinessState;

/// 底层引擎只读能力声明（向前端透明展示合规与平台能力）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineCapabilities {
    /// 产品名称。
    pub product_name: String,
    /// 始终以本地只读模式运行。
    pub read_only_sqlcipher: bool,
    /// 始终以纯硬盘文件方式推导图片密钥，零进程注入。
    pub pure_disk_image_keys: bool,
    /// 物理确认不包含任何常驻进程注入模块。
    pub zero_process_injection: bool,
    /// 当前平台是否内置 MIT 许可的 Windows x64 一次取钥模块。
    pub windows_db_key_supported: bool,
    /// 当前平台是否支持 macOS Keychain 密钥加密存储。
    pub macos_keychain_supported: bool,
    /// 是否支持朋友圈「本地缓存原图优先 + 云端兜底」双通道与残影去重。
    pub sns_dual_channel_media_supported: bool,
    /// 支持的顶层四态标识列表。
    pub supported_states: Vec<String>,
}

/// 进程内只读会话密钥缓存（不落盘明文；macOS 生产持久化额外写入系统 Keychain）。
#[derive(Debug, Default)]
pub struct AppRuntimeStore {
    memory_keys: Arc<InMemoryKeyStore>,
}

/// 前端导入本地密钥的请求参数。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportLocalKeysRequest {
    /// 用户粘贴或前端读取的密钥文本（支持单一 64 位主密钥或 `wechat-keys.json`）。
    #[serde(default)]
    pub key_text: Option<String>,
    /// 可选本地密钥文件路径（当未直接传 `key_text` 时从磁盘读取）。
    #[serde(default)]
    pub key_file_path: Option<String>,
    /// 目标账号目录名（位于默认微信数据目录下）。
    #[serde(default)]
    pub account_dir_name: Option<String>,
    /// 可选自定义 `db_storage` 目录（用于自定义目录或隔离测试）。
    #[serde(default)]
    pub custom_db_storage_dir: Option<String>,
    /// 验证通过后是否写入 macOS Keychain（默认 `true`）。
    #[serde(default = "default_true")]
    pub save_to_keychain: bool,
}

const fn default_true() -> bool {
    true
}

/// 本地密钥导入核验成功后的结构化响应（绝不回显任何原始密钥）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportLocalKeysResponse {
    /// 核验通过后的运行状态（恒为 `ready`）。
    pub state: RuntimeReadinessState,
    /// 导入的密钥形态。
    pub format: KeyImportFormat,
    /// 通过按页只读 SQLCipher 核验的相对库路径列表。
    pub verified_databases: Vec<String>,
    /// 导入的有效密钥条目数。
    pub key_count: usize,
    /// 是否已加密写入 macOS Keychain。
    pub saved_to_keychain: bool,
    /// 归一化后的 Keychain 槽位名。
    pub account_slot: String,
    /// 面向用户的成功摘要。
    pub summary: String,
}

/// Keychain / 会话密钥状态查询返回（仅含元信息，绝不返回明文密钥）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeychainStatusResponse {
    /// 是否存在可用的已核验密钥。
    pub has_saved_key: bool,
    /// 槽位名。
    pub account_slot: String,
    /// 密钥形态（不存在时为 `null`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<KeyImportFormat>,
    /// 密钥条目数。
    pub key_count: usize,
    /// 密钥来源说明（`"memory"` / `"macos_keychain"` / `"none"`）。
    pub source: String,
}

/// 朋友圈只读预览（含双通道原图与残影去重）请求参数。
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnsPreviewRequest {
    /// 默认微信数据目录下的账号目录名。
    #[serde(default)]
    pub account_dir_name: Option<String>,
    /// 可选自定义账号目录（其下包含 `db_storage/` 与可选 `Sns/Img/`）。
    #[serde(default)]
    pub custom_account_dir: Option<String>,
    /// 可选自定义 `kvcomm` 目录列表（未传时自动读取平台默认 `kvcomm` 目录）。
    #[serde(default)]
    pub custom_kvcomm_dirs: Option<Vec<String>>,
    /// 单页返回条数（默认 20，最大 100）。
    #[serde(default)]
    pub limit: Option<i32>,
    /// 偏移量（默认 0）。
    #[serde(default)]
    pub offset: Option<i32>,
    /// 本地无缓存时是否允许尝试微信媒体白名单云端兜底（默认 `false` 纯离线）。
    #[serde(default)]
    pub allow_cloud_fallback: bool,
}

/// 朋友圈单张媒体的预览结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnsPreviewMedia {
    /// 媒体在 XML 中的 `<id>`。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_id: Option<String>,
    /// 解析通道来源。
    pub source: SnsMediaSource,
    /// 是否成功还原出图片。
    pub available: bool,
    /// 清晰状态文案（失效时恒为 `"本地未缓存且原链接已失效"`）。
    pub status_label: String,
    /// 图片 MIME 类型。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// 还原后的图片字节长度。
    pub bytes_len: usize,
    /// 可供前端直接展示的 Data URL（`data:image/jpeg;base64,...`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_url: Option<String>,
    /// 脱敏诊断信息。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// 朋友圈只读预览单条动态。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnsPreviewPost {
    /// 微信动态 ID。
    pub id: String,
    /// 数据库表内 `tid`（无符号十进制）。
    pub tid: String,
    /// 发布者用户名。
    pub username: String,
    /// 发布者展示名。
    pub nickname: String,
    /// 发布时间戳（秒）。
    pub create_time: i64,
    /// 动态正文。
    pub content_desc: String,
    /// 经双通道解析后的媒体列表。
    pub media: Vec<SnsPreviewMedia>,
}

/// 朋友圈只读预览返回结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnsPreviewResponse {
    /// 本次返回的动态数量。
    pub total_returned: usize,
    /// 根据 `SnsUserTimeLineBreakFlagV2` 过滤掉的已删重发残影 `tid` 数量。
    pub filtered_ghost_count: usize,
    /// 是否成功纯硬盘动态推导出当前账号的图片解密密钥。
    pub image_keys_derived: bool,
    /// 动态列表（最新在前）。
    pub posts: Vec<SnsPreviewPost>,
}

/// 将字节编码为标准 Base64（零额外依赖，供前端 Data URL 预览使用）。
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = usize::from(*chunk.get(1).unwrap_or(&0));
        let b2 = usize::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(triple >> 18) & 0x3f] as char);
        out.push(TABLE[(triple >> 12) & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(triple >> 6) & 0x3f] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[triple & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn resolve_account_and_db_storage(
    account_dir_name: Option<&str>,
    custom_account_dir: Option<&str>,
    custom_db_storage_dir: Option<&str>,
) -> Result<(Option<PathBuf>, PathBuf, String), xpa_core::state::CommandError> {
    if let Some(custom_db) = custom_db_storage_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let db_path = PathBuf::from(custom_db);
        let account_dir = db_path.parent().map(PathBuf::from);
        let slot = xpa_core::macos_access::sanitize_keychain_slot(
            account_dir_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    account_dir
                        .as_deref()
                        .and_then(|p| p.file_name())
                        .and_then(|n| n.to_str())
                })
                .unwrap_or(xpa_core::macos_access::DEFAULT_KEYCHAIN_ACCOUNT),
        );
        return Ok((account_dir, db_path, slot));
    }

    if let Some(custom_acc) = custom_account_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let acc_path = PathBuf::from(custom_acc);
        let db_path = acc_path.join("db_storage");
        let slot = xpa_core::macos_access::sanitize_keychain_slot(
            account_dir_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| acc_path.file_name().and_then(|n| n.to_str()))
                .unwrap_or(xpa_core::macos_access::DEFAULT_KEYCHAIN_ACCOUNT),
        );
        return Ok((Some(acc_path), db_path, slot));
    }

    let root = xpa_core::macos_access::default_macos_wechat_data_dir().ok_or_else(|| {
        xpa_core::state::CommandError {
            code: "ENV_UNREADY".into(),
            state: RuntimeReadinessState::EnvUnready,
            message: "未定位到本地微信 4.x 数据目录。".into(),
            recoverable: true,
            next_action: "请确认已安装微信 4.x 并授予完全磁盘访问权限。".into(),
        }
    })?;

    if let Some(name) = account_dir_name.map(str::trim).filter(|s| !s.is_empty()) {
        // 阻止路径穿越
        if name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(xpa_core::state::CommandError {
                code: "INVALID_ARGUMENTS".into(),
                state: RuntimeReadinessState::EnvUnready,
                message: "账号目录名包含非法路径字符。".into(),
                recoverable: true,
                next_action: "请从体检结果列表中重新选择本地微信账号。".into(),
            });
        }
        let acc_path = root.join(name);
        let db_path = acc_path.join("db_storage");
        return Ok((
            Some(acc_path),
            db_path,
            xpa_core::macos_access::sanitize_keychain_slot(name),
        ));
    }

    let probe = xpa_core::macos_access::probe_directory_with_timeout(
        &root,
        std::time::Duration::from_millis(xpa_core::macos_access::DEFAULT_PROBE_TIMEOUT_MS),
    );
    if let Some(first) = probe.discovered_accounts.first() {
        let acc_path = root.join(&first.account_dir_name);
        let db_path = acc_path.join("db_storage");
        return Ok((
            Some(acc_path),
            db_path,
            xpa_core::macos_access::sanitize_keychain_slot(&first.account_dir_name),
        ));
    }

    Err(xpa_core::state::CommandError {
        code: if probe.status == xpa_core::macos_access::DirectoryProbeStatus::PermissionDenied {
            "FULL_DISK_ACCESS_REQUIRED".into()
        } else {
            "ENV_UNREADY".into()
        },
        state: RuntimeReadinessState::EnvUnready,
        message: probe.summary,
        recoverable: true,
        next_action: probe.next_action,
    })
}

/// Tauri 2 类型化 IPC 命令集合。
pub mod commands {
    use std::path::PathBuf;
    use std::time::Duration;

    use tauri::{AppHandle, Runtime, State};
    use xpa_core::image_keys::default_kvcomm_dirs;
    use xpa_core::macos_access::{
        self, DirectoryProbeResult, KeyStore, MacOsKeychainStore, OpenSettingsResult,
        DEFAULT_KEYCHAIN_ACCOUNT, DEFAULT_PROBE_TIMEOUT_MS,
    };
    use xpa_core::sns::{self, CachedContact};
    use xpa_core::sns_media::{
        self, OfflineOnlyCloudFetcher, SnsImgCacheIndex, SystemCurlCloudFetcher,
    };
    use xpa_core::state::{
        self, CommandError, HealthCheckResponse, RuntimeCheckInput, RuntimeEvaluation,
        RuntimeReadinessState, SessionReadySummary,
    };

    use crate::{
        encode_base64, resolve_account_and_db_storage, AppRuntimeStore, EngineCapabilities,
        ImportLocalKeysRequest, ImportLocalKeysResponse, KeychainStatusResponse, SnsPreviewMedia,
        SnsPreviewPost, SnsPreviewRequest, SnsPreviewResponse,
    };

    /// 真实环境健康自检（不接受绕过门禁的测试覆盖参数；在后台工作线程执行，绝不阻塞主线程）。
    #[tauri::command]
    pub async fn health_check() -> HealthCheckResponse {
        tauri::async_runtime::spawn_blocking(|| {
            state::default_host_health_check(env!("CARGO_PKG_VERSION"))
        })
        .await
        .unwrap_or_else(|_| HealthCheckResponse {
            app_name: "线索 AI 私域助手".into(),
            app_version: env!("CARGO_PKG_VERSION").into(),
            platform: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            read_only_mode: true,
            state: RuntimeReadinessState::EnvUnready,
            summary: "后台健康自检任务异常退出，已按未就绪状态安全拦截。".into(),
            next_action: "请点击「重新自检」重试。".into(),
            checks: Vec::new(),
        })
    }

    /// 根据前端传入的环境探测参数评估顶层 4 态契约。
    #[tauri::command]
    pub fn evaluate_runtime_state(input: RuntimeCheckInput) -> RuntimeEvaluation {
        state::evaluate_runtime_state(&input)
    }

    /// 校验并拦截只读会话建立请求：就绪时返回摘要，否则返回结构化 [`CommandError`]。
    ///
    /// # Errors
    ///
    /// 当平台参数非法或处于未就绪/版本拦截/缺密钥任一状态时返回结构化错误。
    #[tauri::command]
    pub fn validate_session_request(
        input: RuntimeCheckInput,
    ) -> Result<SessionReadySummary, CommandError> {
        state::validate_session_request(&input)
    }

    /// 返回裁剪后底层只读引擎的合规与平台能力摘要。
    #[tauri::command]
    pub fn get_engine_capabilities() -> EngineCapabilities {
        let windows_db_key_supported = xpa_native::wxkey::WxKey::new()
            .map(|k| k.is_available())
            .unwrap_or(false);
        EngineCapabilities {
            product_name: "线索 AI 私域助手".into(),
            read_only_sqlcipher: true,
            pure_disk_image_keys: true,
            zero_process_injection: true,
            windows_db_key_supported,
            macos_keychain_supported: cfg!(target_os = "macos"),
            sns_dual_channel_media_supported: true,
            supported_states: vec![
                "env_unready".into(),
                "version_gated".into(),
                "key_missing_or_invalid".into(),
                "ready".into(),
            ],
        }
    }

    /// 独立子进程 5 秒防挂死目录探测（在阻塞工作线程池执行，绝不阻塞主线程与界面）。
    #[tauri::command]
    pub async fn probe_macos_wechat_access(
        timeout_ms: Option<u64>,
        custom_dir: Option<String>,
    ) -> DirectoryProbeResult {
        let clamped_ms = timeout_ms.unwrap_or(DEFAULT_PROBE_TIMEOUT_MS).clamp(100, 10_000);
        let timeout = Duration::from_millis(clamped_ms);
        let task = tauri::async_runtime::spawn_blocking(move || match custom_dir {
            Some(dir) if !dir.trim().is_empty() => {
                macos_access::probe_directory_with_timeout(&PathBuf::from(dir.trim()), timeout)
            }
            _ => macos_access::probe_default_macos_wechat_dir(timeout),
        });
        match task.await {
            Ok(result) => result,
            Err(_) => DirectoryProbeResult {
                status: macos_access::DirectoryProbeStatus::IoError,
                readiness_state: RuntimeReadinessState::EnvUnready,
                data_dir_exists: false,
                full_disk_access_granted: false,
                timed_out: false,
                elapsed_ms: 0,
                account_count: 0,
                discovered_accounts: Vec::new(),
                summary: "后台目录体检任务意外中止，已安全回退为未就绪状态。".into(),
                next_action: "请点击「重新体检」重试。".into(),
            },
        }
    }

    /// 一键拉起 macOS 系统设置「完全磁盘访问权限」页。
    ///
    /// # Errors
    ///
    /// 非 macOS 平台或系统拉起失败时返回结构化 [`CommandError`]。
    #[tauri::command]
    pub fn open_macos_full_disk_access_settings() -> Result<OpenSettingsResult, CommandError> {
        macos_access::open_full_disk_access_settings()
    }

    /// 导入本地 64 位主密钥或 `wechat-keys.json`，经真实按页只读 SQLCipher 核验后加密写入 Keychain。
    ///
    /// # Errors
    ///
    /// 格式不合法、数据库目录未就绪、密钥与本地库不匹配或 Keychain 写入失败时返回 [`CommandError`]。
    #[tauri::command]
    pub async fn import_local_db_keys(
        state: State<'_, AppRuntimeStore>,
        request: ImportLocalKeysRequest,
    ) -> Result<ImportLocalKeysResponse, CommandError> {
        let memory_keys = state.memory_keys.clone();
        let task = tauri::async_runtime::spawn_blocking(move || {
            let bundle = if let Some(text) = request
                .key_text
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                macos_access::parse_key_import_content(text)?
            } else if let Some(file_path) = request
                .key_file_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                macos_access::parse_key_import_file(&PathBuf::from(file_path))?
            } else {
                return Err(CommandError {
                    code: "KEY_MISSING".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: "请提供 64 位主密钥或选择 wechat-keys.json 密钥文件。".into(),
                    recoverable: true,
                    next_action: "粘贴密钥或选择本地文件后重新点击核验。".into(),
                });
            };

            let (_account_dir, db_storage, account_slot) = resolve_account_and_db_storage(
                request.account_dir_name.as_deref(),
                None,
                request.custom_db_storage_dir.as_deref(),
            )?;

            let report = macos_access::verify_key_bundle_against_db_storage(&bundle, &db_storage)?;

            let mut saved_to_keychain = false;
            if request.save_to_keychain && cfg!(target_os = "macos") {
                let kc = MacOsKeychainStore::default();
                kc.save(&account_slot, &bundle)?;
                saved_to_keychain = true;
            }
            memory_keys.save(&account_slot, &bundle)?;

            Ok(ImportLocalKeysResponse {
                state: RuntimeReadinessState::Ready,
                format: report.format,
                verified_databases: report.verified_databases,
                key_count: report.key_count,
                saved_to_keychain,
                account_slot,
                summary: if saved_to_keychain {
                    "密钥已通过按页只读 SQLCipher 核验并加密存入 macOS Keychain，可离线同步。"
                        .into()
                } else {
                    "密钥已通过按页只读 SQLCipher 核验并载入当前只读会话。".into()
                },
            })
        });

        task.await.map_err(|_| CommandError {
            code: "KEY_VERIFY_TASK_FAILED".into(),
            state: RuntimeReadinessState::KeyMissingOrInvalid,
            message: "后台密钥核验任务异常退出。".into(),
            recoverable: true,
            next_action: "请重新尝试导入密钥。".into(),
        })?
    }

    /// 查询当前账号槽位在内存或 macOS Keychain 中是否已保存核验通过的密钥（绝不回传明文密钥）。
    #[tauri::command]
    pub fn get_saved_keychain_status(
        state: State<'_, AppRuntimeStore>,
        account_slot: Option<String>,
    ) -> KeychainStatusResponse {
        let slot = macos_access::sanitize_keychain_slot(
            account_slot.as_deref().unwrap_or(DEFAULT_KEYCHAIN_ACCOUNT),
        );
        if let Ok(Some(bundle)) = state.memory_keys.load(&slot) {
            return KeychainStatusResponse {
                has_saved_key: true,
                account_slot: slot,
                format: Some(bundle.format),
                key_count: bundle.key_count(),
                source: "memory".into(),
            };
        }
        if cfg!(target_os = "macos") {
            let kc = MacOsKeychainStore::default();
            if let Ok(Some(bundle)) = kc.load(&slot) {
                return KeychainStatusResponse {
                    has_saved_key: true,
                    account_slot: slot,
                    format: Some(bundle.format),
                    key_count: bundle.key_count(),
                    source: "macos_keychain".into(),
                };
            }
        }
        KeychainStatusResponse {
            has_saved_key: false,
            account_slot: slot,
            format: None,
            key_count: 0,
            source: "none".into(),
        }
    }

    /// 清除内存及 macOS Keychain 中已保存的密钥。
    ///
    /// # Errors
    ///
    /// 清理系统 Keychain 失败时返回结构化 [`CommandError`]。
    #[tauri::command]
    pub fn clear_saved_keychain_keys(
        state: State<'_, AppRuntimeStore>,
        account_slot: Option<String>,
    ) -> Result<bool, CommandError> {
        let slot = macos_access::sanitize_keychain_slot(
            account_slot.as_deref().unwrap_or(DEFAULT_KEYCHAIN_ACCOUNT),
        );
        let mem_deleted = state.memory_keys.delete(&slot)?;
        let kc_deleted = if cfg!(target_os = "macos") {
            MacOsKeychainStore::default().delete(&slot)?
        } else {
            false
        };
        Ok(mem_deleted || kc_deleted)
    }

    /// 只读加载朋友圈列表（自动过滤 `SnsUserTimeLineBreakFlagV2` 已删重发残影 `tid`），
    /// 并执行「本地 `Sns/Img/` 缓存原图优先 + 云端兜底」双通道图片还原。
    ///
    /// # Errors
    ///
    /// 环境未就绪、缺少有效密钥或只读查询 `sns/sns.db` 失败时返回结构化 [`CommandError`]。
    #[tauri::command]
    pub async fn load_sns_moments_preview(
        state: State<'_, AppRuntimeStore>,
        request: SnsPreviewRequest,
    ) -> Result<SnsPreviewResponse, CommandError> {
        let memory_keys = state.memory_keys.clone();
        let task = tauri::async_runtime::spawn_blocking(move || {
            let (account_dir, db_storage, account_slot) = resolve_account_and_db_storage(
                request.account_dir_name.as_deref(),
                request.custom_account_dir.as_deref(),
                None,
            )?;

            let bundle = if let Some(b) = memory_keys.load(&account_slot)? {
                b
            } else if cfg!(target_os = "macos") {
                MacOsKeychainStore::default()
                    .load(&account_slot)?
                    .ok_or_else(|| CommandError {
                        code: "KEY_MISSING".into(),
                        state: RuntimeReadinessState::KeyMissingOrInvalid,
                        message: "尚未导入该账号的只读数据库密钥。".into(),
                        recoverable: true,
                        next_action: "请先在概览页导入 64 位主密钥或 wechat-keys.json。".into(),
                    })?
            } else {
                return Err(CommandError {
                    code: "KEY_MISSING".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: "尚未导入该账号的只读数据库密钥。".into(),
                    recoverable: true,
                    next_action: "请先在概览页导入 64 位主密钥或 wechat-keys.json。".into(),
                });
            };

            let account = bundle
                .open_read_only_account(&db_storage)
                .map_err(|_| CommandError {
                    code: "ENV_UNREADY".into(),
                    state: RuntimeReadinessState::EnvUnready,
                    message: "无法以只读方式打开目标账号的 db_storage 目录。".into(),
                    recoverable: true,
                    next_action: "请确认磁盘权限与账号目录均有效。".into(),
                })?;

            let limit = request.limit.unwrap_or(20).clamp(1, 100);
            let offset = request.offset.unwrap_or(0).max(0);
            let (raw_posts, filtered_ghost_count) = account
                .sns_timeline_with_dedup_stats(limit, offset, &[], None, 0, 0)
                .map_err(|_| CommandError {
                    code: "KEY_MISMATCH".into(),
                    state: RuntimeReadinessState::KeyMissingOrInvalid,
                    message: "只读解析 sns/sns.db 失败，密钥可能已失效或不匹配。".into(),
                    recoverable: true,
                    next_action: "请重新核验并导入该账号的最新数据库密钥。".into(),
                })?;

            // 纯硬盘动态推导当前账号的图片解密密钥（零硬编码密钥）
            let kvcomm_dirs: Vec<PathBuf> = match &request.custom_kvcomm_dirs {
                Some(dirs) => dirs.iter().map(PathBuf::from).collect(),
                None => default_kvcomm_dirs(),
            };
            let image_keys = account_dir.as_deref().and_then(|acc| {
                if kvcomm_dirs.is_empty() {
                    return None;
                }
                let wxid = acc.file_name().and_then(|n| n.to_str());
                sns_media::derive_account_image_keys(&kvcomm_dirs, acc, wxid, None).ok()
            });
            let cache_index = account_dir
                .as_deref()
                .and_then(macos_access::find_sns_img_cache_dir)
                .map(|dir| SnsImgCacheIndex::build(&dir));

            let offline_fetcher = OfflineOnlyCloudFetcher;
            let cloud_fetcher = SystemCurlCloudFetcher::default();
            let fetcher: &dyn sns_media::CloudMediaFetcher = if request.allow_cloud_fallback {
                &cloud_fetcher
            } else {
                &offline_fetcher
            };

            let mut posts = Vec::with_capacity(raw_posts.len());
            for native_post in raw_posts {
                let fallback_contact = CachedContact {
                    display_name: None,
                    avatar_url: None,
                };
                let enriched = sns::enrich_post(native_post, Some(&fallback_contact));
                let tl_id = if enriched.id.is_empty() {
                    enriched.tid.as_str()
                } else {
                    enriched.id.as_str()
                };
                let mut resolved_media = Vec::with_capacity(enriched.media.len());
                for item in &enriched.media {
                    let resolved = sns_media::resolve_sns_media_dual_channel(
                        tl_id,
                        item,
                        cache_index.as_ref(),
                        image_keys.as_ref(),
                        fetcher,
                    );
                    let data_url = match (&resolved.data, &resolved.mime) {
                        (Some(bytes), Some(mime)) => {
                            Some(format!("data:{mime};base64,{}", encode_base64(bytes)))
                        }
                        _ => None,
                    };
                    resolved_media.push(SnsPreviewMedia {
                        media_id: item.id.clone(),
                        source: resolved.source,
                        available: resolved.available,
                        status_label: resolved.status_label,
                        mime: resolved.mime,
                        bytes_len: resolved.bytes_len,
                        data_url,
                        diagnostic: resolved.diagnostic,
                    });
                }
                posts.push(SnsPreviewPost {
                    id: enriched.id,
                    tid: enriched.tid,
                    username: enriched.username,
                    nickname: enriched.nickname,
                    create_time: enriched.create_time,
                    content_desc: enriched.content_desc,
                    media: resolved_media,
                });
            }

            Ok(SnsPreviewResponse {
                total_returned: posts.len(),
                filtered_ghost_count,
                image_keys_derived: image_keys.is_some(),
                posts,
            })
        });

        task.await.map_err(|_| CommandError {
            code: "SNS_PREVIEW_TASK_FAILED".into(),
            state: RuntimeReadinessState::EnvUnready,
            message: "后台朋友圈只读加载任务异常退出。".into(),
            recoverable: true,
            next_action: "请重试加载朋友圈。".into(),
        })?
    }

    /// 当以 `--verify-ipc` 实窗双路验真模式启动时，前端在真实 WebView 中调用完真实 IPC 后回传结果并退出窗口。
    #[tauri::command]
    pub fn report_ipc_verification<R: Runtime>(app: AppHandle<R>, report_json: String, ok: bool) {
        println!("XPA_IPC_VERIFY_RESULT={report_json}");
        app.exit(if ok { 0 } else { 2 });
    }
}

/// 构建带已注册 IPC 命令的 Tauri Builder。
///
/// 仅在 `--verify-ipc` 实窗双路验真模式下额外注册 `report_ipc_verification`（其内部会调用 `app.exit`），
/// 避免普通运行模式下渲染层误触退出命令。
fn configure_builder<R: tauri::Runtime>(
    builder: tauri::Builder<R>,
    verify_ipc_mode: bool,
) -> tauri::Builder<R> {
    let builder = builder.manage(AppRuntimeStore::default());
    if verify_ipc_mode {
        builder.invoke_handler(tauri::generate_handler![
            commands::health_check,
            commands::evaluate_runtime_state,
            commands::validate_session_request,
            commands::get_engine_capabilities,
            commands::probe_macos_wechat_access,
            commands::open_macos_full_disk_access_settings,
            commands::import_local_db_keys,
            commands::get_saved_keychain_status,
            commands::clear_saved_keychain_keys,
            commands::load_sns_moments_preview,
            commands::report_ipc_verification,
        ])
    } else {
        builder.invoke_handler(tauri::generate_handler![
            commands::health_check,
            commands::evaluate_runtime_state,
            commands::validate_session_request,
            commands::get_engine_capabilities,
            commands::probe_macos_wechat_access,
            commands::open_macos_full_disk_access_settings,
            commands::import_local_db_keys,
            commands::get_saved_keychain_status,
            commands::clear_saved_keychain_keys,
            commands::load_sns_moments_preview,
        ])
    }
}

/// 桌面端入口函数。
///
/// 传入 `--verify-ipc` 时会正常创建真实桌面窗口并在真实 WebView 加载完成后，通过真实
/// `window.__TAURI_INTERNALS__.invoke` 依次调用 `health_check`（成功路）、
/// `probe_macos_wechat_access`（防挂死探测）、`import_local_db_keys`（非法密钥拦截路）与
/// `validate_session_request`（未就绪/无效参数拦截路），打印原始 JSON 结果后自动退出。
pub fn run() {
    let verify_ipc_mode = std::env::args().any(|arg| arg == "--verify-ipc");

    let builder = configure_builder(tauri::Builder::default(), verify_ipc_mode);

    let builder = if verify_ipc_mode {
        builder.on_page_load(|webview, payload| {
            if matches!(payload.event(), tauri::webview::PageLoadEvent::Finished) {
                let script = r"
                    (async () => {
                      const invoke = window.__TAURI_INTERNALS__?.invoke;
                      if (typeof invoke !== 'function') {
                        throw new Error('TAURI_INTERNALS_UNAVAILABLE');
                      }
                      const health = await invoke('health_check');
                      const capabilities = await invoke('get_engine_capabilities');
                      const probe = await invoke('probe_macos_wechat_access', {
                        timeoutMs: 1500,
                        customDir: null
                      });
                      let invalidKeyError = null;
                      try {
                        await invoke('import_local_db_keys', {
                          request: {
                            keyText: 'invalid-short-key',
                            saveToKeychain: false
                          }
                        });
                      } catch (err) {
                        invalidKeyError = err;
                      }
                      let unreadyError = null;
                      try {
                        await invoke('validate_session_request', {
                          input: {
                            platform: 'windows',
                            dataDirExists: false,
                            fullDiskAccessGranted: true,
                            wechatVersion: '3.9.12.15',
                            yellowRiskAcknowledged: false,
                            dbKeyHex: 'invalid-short-key'
                          }
                        });
                      } catch (err) {
                        unreadyError = err;
                      }
                      let invalidParamError = null;
                      try {
                        await invoke('validate_session_request', {
                          input: {
                            platform: 'unsupported_os',
                            dataDirExists: true,
                            fullDiskAccessGranted: true,
                            wechatVersion: '4.0.3.22',
                            yellowRiskAcknowledged: false,
                            dbKeyHex: null
                          }
                        });
                      } catch (err) {
                        invalidParamError = err;
                      }
                      const rootText = document.getElementById('root')?.textContent ?? '';
                      const rootRendered = rootText.includes('线索 AI 私域助手');
                      const ok = Boolean(
                        rootRendered &&
                        health &&
                        health.readOnlyMode === true &&
                        typeof health.state === 'string' &&
                        capabilities &&
                        capabilities.zeroProcessInjection === true &&
                        capabilities.snsDualChannelMediaSupported === true &&
                        probe &&
                        typeof probe.status === 'string' &&
                        invalidKeyError &&
                        invalidKeyError.code === 'KEY_INVALID_FORMAT' &&
                        invalidKeyError.state === 'key_missing_or_invalid' &&
                        unreadyError &&
                        unreadyError.code === 'ENV_UNREADY' &&
                        unreadyError.state === 'env_unready' &&
                        invalidParamError &&
                        invalidParamError.code === 'INVALID_ARGUMENTS'
                      );
                      await invoke('report_ipc_verification', {
                        reportJson: JSON.stringify({
                          rootRendered,
                          health,
                          capabilities,
                          probe: {
                            status: probe?.status,
                            readinessState: probe?.readinessState,
                            timedOut: probe?.timedOut,
                            elapsedMs: probe?.elapsedMs,
                            accountCount: probe?.accountCount
                          },
                          invalidKeyError,
                          unreadyError,
                          invalidParamError
                        }),
                        ok
                      });
                    })().catch((err) => {
                      const invoke = window.__TAURI_INTERNALS__?.invoke;
                      if (typeof invoke === 'function') {
                        invoke('report_ipc_verification', {
                          reportJson: JSON.stringify({ fatal: String(err) }),
                          ok: false
                        });
                      }
                    });
                ";
                let _ = webview.eval(script);
            }
        })
    } else {
        builder
    };

    let builder = if verify_ipc_mode {
        builder.setup(|app| {
            #[cfg(target_os = "macos")]
            {
                app.set_activation_policy(tauri::ActivationPolicy::Prohibited);
            }
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_title("线索 AI 私域助手（IPC 双路自检中）");
                let _ = window.hide();
            }
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(30));
                eprintln!("XPA_IPC_VERIFY_TIMEOUT=30s");
                handle.exit(3);
            });
            Ok(())
        })
    } else {
        builder.setup(|app| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
            Ok(())
        })
    };

    if let Err(err) = builder.run(tauri::generate_context!()) {
        eprintln!("failed to run Xiansuo Private Assistant: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
#[expect(
    clippy::cast_possible_truncation,
    reason = "集成测试使用确定性夹具与断言"
)]
mod tests {
    use super::*;
    use aes::cipher::{BlockModeEncrypt, KeyInit};
    use serde_json::{json, Value};
    use tauri::ipc::{CallbackFn, InvokeBody};
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, INVOKE_KEY};
    use tauri::webview::InvokeRequest;
    use tauri::Url;
    use xpa_core::sns_media::{sns_cache_key_md5, SNS_MEDIA_UNAVAILABLE_LABEL};
    use xpa_core::state::RuntimeReadinessState;
    use xpa_native::fixture::{Fixture, SnsPostSpec, TestDir, T0};

    const SYNTHETIC_KEY_64: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn build_test_app() -> tauri::App<tauri::test::MockRuntime> {
        configure_builder(mock_builder(), false)
            .build(mock_context(noop_assets()))
            .expect("mock tauri app should build")
    }

    fn invoke_cmd(
        webview: &tauri::WebviewWindow<tauri::test::MockRuntime>,
        cmd: &str,
        body: Value,
    ) -> Result<Value, Value> {
        let origin = if cfg!(any(windows, target_os = "android")) {
            "http://tauri.localhost"
        } else {
            "tauri://localhost"
        };
        let req = InvokeRequest {
            cmd: cmd.into(),
            callback: CallbackFn(0),
            error: CallbackFn(1),
            url: Url::parse(origin).expect("valid localhost url"),
            body: InvokeBody::Json(body),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        };
        match get_ipc_response(webview, req) {
            Ok(body) => Ok(body.deserialize().expect("valid success json")),
            Err(value) => Err(value),
        }
    }

    fn make_test_jpeg(w: u16, h: u16) -> Vec<u8> {
        let mut out = Vec::new();
        let mut pixels = Vec::with_capacity(usize::from(w) * usize::from(h) * 3);
        for y in 0..usize::from(h) {
            for x in 0..usize::from(w) {
                let r = ((x * 37 + y * 17) ^ (x * y)) as u8;
                let g = ((x * 13 + y * 53) ^ (x + y * 7)) as u8;
                let b = ((x * 29 + y * 41) ^ ((x ^ y) * 3)) as u8;
                pixels.extend_from_slice(&[r, g, b]);
            }
        }
        jpeg_encoder::Encoder::new(&mut out, 90)
            .encode(&pixels, w, h, jpeg_encoder::ColorType::Rgb)
            .unwrap();
        out
    }

    fn encrypt_v2_sample(
        plain: &[u8],
        aes_len: usize,
        xor_len: usize,
        aes_key: &[u8; 16],
        xor_key: u8,
    ) -> Vec<u8> {
        let aes_part = &plain[..aes_len];
        let xor_part = &plain[plain.len() - xor_len..];
        let raw_part = &plain[aes_len..plain.len() - xor_len];
        let pad = 16 - aes_part.len() % 16;
        let mut padded = aes_part.to_vec();
        padded.extend(std::iter::repeat_n(pad as u8, pad));
        let mut enc = ecb::Encryptor::<aes::Aes128>::new(aes_key.into());
        let mut cipher = Vec::new();
        for chunk in padded.chunks(16) {
            let mut block = aes::cipher::Array::try_from(chunk).expect("16-byte block");
            enc.encrypt_block(&mut block);
            cipher.extend_from_slice(&block);
        }
        let mut out = vec![0x07, 0x08, 0x56, 0x32, 0x08, 0x07];
        out.extend_from_slice(&i32::try_from(aes_len).unwrap().to_le_bytes());
        out.extend_from_slice(&i32::try_from(xor_len).unwrap().to_le_bytes());
        out.push(0x01);
        out.extend(cipher);
        out.extend_from_slice(raw_part);
        out.extend(xor_part.iter().map(|b| b ^ xor_key));
        out
    }

    #[test]
    fn normal_mode_does_not_expose_report_ipc_verification() {
        let app = build_test_app();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .expect("mock webview");

        let err = invoke_cmd(
            &webview,
            "report_ipc_verification",
            json!({ "reportJson": "{}", "ok": true }),
        )
        .expect_err("report_ipc_verification must not be registered in normal mode");
        assert!(
            err.as_str()
                .is_some_and(|msg| msg.contains("report_ipc_verification")),
            "unexpected rejection payload: {err:?}"
        );
    }

    #[test]
    fn ipc_health_check_and_capabilities_succeed() {
        let app = build_test_app();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .expect("mock webview");

        let health = invoke_cmd(&webview, "health_check", json!({})).expect("health_check ok");
        assert_eq!(health["readOnlyMode"], json!(true));
        assert!(matches!(
            health["state"].as_str(),
            Some("env_unready" | "version_gated" | "key_missing_or_invalid" | "ready")
        ));

        let caps =
            invoke_cmd(&webview, "get_engine_capabilities", json!({})).expect("capabilities ok");
        assert_eq!(caps["readOnlySqlcipher"], json!(true));
        assert_eq!(caps["pureDiskImageKeys"], json!(true));
        assert_eq!(caps["zeroProcessInjection"], json!(true));
        assert_eq!(caps["snsDualChannelMediaSupported"], json!(true));
    }

    #[test]
    fn ipc_covers_all_four_states_and_structured_error_rejection() {
        let app = build_test_app();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .expect("mock webview");

        // 1. env_unready
        let env_unready_input = json!({
            "input": {
                "platform": "windows",
                "dataDirExists": false,
                "fullDiskAccessGranted": true,
                "wechatVersion": "4.0.3.22",
                "yellowRiskAcknowledged": false,
                "dbKeyHex": SYNTHETIC_KEY_64
            }
        });
        let eval_1 = invoke_cmd(&webview, "evaluate_runtime_state", env_unready_input.clone())
            .expect("evaluate_runtime_state ok");
        assert_eq!(eval_1["state"], json!(RuntimeReadinessState::EnvUnready));
        let err_1 = invoke_cmd(&webview, "validate_session_request", env_unready_input)
            .expect_err("env_unready must be rejected");
        assert_eq!(err_1["code"], json!("ENV_UNREADY"));
        assert_eq!(err_1["state"], json!("env_unready"));

        // 2. version_gated
        let version_gated_input = json!({
            "input": {
                "platform": "windows",
                "dataDirExists": true,
                "fullDiskAccessGranted": true,
                "wechatVersion": "3.9.12.15",
                "yellowRiskAcknowledged": false,
                "dbKeyHex": SYNTHETIC_KEY_64
            }
        });
        let eval_2 = invoke_cmd(
            &webview,
            "evaluate_runtime_state",
            version_gated_input.clone(),
        )
        .expect("evaluate_runtime_state ok");
        assert_eq!(eval_2["state"], json!(RuntimeReadinessState::VersionGated));
        let err_2 = invoke_cmd(&webview, "validate_session_request", version_gated_input)
            .expect_err("version_gated must be rejected");
        assert_eq!(err_2["code"], json!("VERSION_BLOCKED"));
        assert_eq!(err_2["state"], json!("version_gated"));

        // 3. key_missing_or_invalid
        let key_invalid_input = json!({
            "input": {
                "platform": "windows",
                "dataDirExists": true,
                "fullDiskAccessGranted": true,
                "wechatVersion": "4.0.3.22",
                "yellowRiskAcknowledged": false,
                "dbKeyHex": "bad-key"
            }
        });
        let eval_3 = invoke_cmd(
            &webview,
            "evaluate_runtime_state",
            key_invalid_input.clone(),
        )
        .expect("evaluate_runtime_state ok");
        assert_eq!(
            eval_3["state"],
            json!(RuntimeReadinessState::KeyMissingOrInvalid)
        );
        let err_3 = invoke_cmd(&webview, "validate_session_request", key_invalid_input)
            .expect_err("key_missing_or_invalid must be rejected");
        assert_eq!(err_3["code"], json!("KEY_INVALID_FORMAT"));
        assert_eq!(err_3["state"], json!("key_missing_or_invalid"));

        // 4. ready
        let ready_input = json!({
            "input": {
                "platform": "windows",
                "dataDirExists": true,
                "fullDiskAccessGranted": true,
                "wechatVersion": "4.0.3.22",
                "yellowRiskAcknowledged": false,
                "dbKeyHex": SYNTHETIC_KEY_64
            }
        });
        let eval_4 = invoke_cmd(&webview, "evaluate_runtime_state", ready_input.clone())
            .expect("evaluate_runtime_state ok");
        assert_eq!(eval_4["state"], json!(RuntimeReadinessState::Ready));
        let ok_4 = invoke_cmd(&webview, "validate_session_request", ready_input)
            .expect("ready state must succeed");
        assert_eq!(ok_4["state"], json!("ready"));
        assert_eq!(ok_4["readOnlyMode"], json!(true));
        assert_eq!(ok_4["keyHexLength"], json!(64));

        // Invalid platform argument rejection
        let bad_platform = json!({
            "input": {
                "platform": "unsupported_os",
                "dataDirExists": true,
                "fullDiskAccessGranted": true,
                "wechatVersion": "4.0.3.22",
                "yellowRiskAcknowledged": false,
                "dbKeyHex": SYNTHETIC_KEY_64
            }
        });
        let err_platform = invoke_cmd(&webview, "validate_session_request", bad_platform)
            .expect_err("invalid platform must be rejected");
        assert_eq!(err_platform["code"], json!("INVALID_ARGUMENTS"));
    }

    #[test]
    fn ipc_s3_probe_key_import_dedup_and_dual_channel_sns_preview() {
        let app = build_test_app();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .expect("mock webview");

        let root = TestDir::new("xpa-s3-ipc-e2e");
        let fixture = Fixture::new(&root, "wxid_test_0001");
        let account_dir = root.join("wxid_test_0001");
        let sns_img_dir = account_dir.join("Sns").join("Img");
        let kvcomm_dir = root.join("kvcomm");
        std::fs::create_dir_all(&sns_img_dir).unwrap();
        std::fs::create_dir_all(&kvcomm_dir).unwrap();

        // 写入带已删重发残影（tid=1001）与保留动态（tid=1002，含 2 张图：1 张命中本地 V2 缓存，1 张缺失）的 sns.db
        fixture.sns_db_with_break_flags(
            &[
                SnsPostSpec {
                    tid: 1001,
                    user: "wxid_me",
                    create_time: T0,
                    desc: "deleted ghost",
                    kind: 1,
                    media: 1,
                    likes: &[],
                    extra: "",
                },
                SnsPostSpec {
                    tid: 1002,
                    user: "wxid_me",
                    create_time: T0 + 60,
                    desc: "valid post with cached and missing media",
                    kind: 1,
                    media: 2,
                    likes: &[],
                    extra: "",
                },
            ],
            &[("wxid_me", 1001)],
        );

        // 动态推导图片密钥夹具（零硬编码）
        let code: u64 = 654_321;
        std::fs::write(kvcomm_dir.join(format!("key_{code}.statistic")), b"").unwrap();
        let (xor_key, aes_str) = xpa_core::keys::derive_image_keys(code, "wxid_test_0001");
        let aes_key = xpa_core::decrypt::parse_aes_key(&aes_str).unwrap();

        let thumb = make_test_jpeg(64, 64);
        let thumb_aes_len = (thumb.len() - 16).min(1024);
        let thumb_v2 = encrypt_v2_sample(&thumb, thumb_aes_len, 16, &aes_key, xor_key);
        std::fs::write(account_dir.join("sample_t.dat"), &thumb_v2).unwrap();

        // 为 media_id = "1" 写入 mt=2 高清 V2 缓存（含尾随垃圾字节验证 FF D9 截断）；media_id = "2" 故意留空
        let hd = make_test_jpeg(128, 96);
        let mut hd_padded = hd.clone();
        hd_padded.extend_from_slice(&[0x55, 0x66, 0x77, 0x88]);
        let cache_key = sns_cache_key_md5("1002", "1", 2);
        let hd_v2 = encrypt_v2_sample(&hd_padded, 1024, 64, &aes_key, xor_key);
        std::fs::write(sns_img_dir.join(&cache_key), &hd_v2).unwrap();

        // 1. 探测目录可读与不存在目录
        let probe_ok = invoke_cmd(
            &webview,
            "probe_macos_wechat_access",
            json!({ "timeoutMs": 3000, "customDir": root.path().to_string_lossy() }),
        )
        .expect("probe readable");
        assert_eq!(probe_ok["status"], json!("readable"));
        assert_eq!(probe_ok["accountCount"], json!(1));

        let probe_missing = invoke_cmd(
            &webview,
            "probe_macos_wechat_access",
            json!({
                "timeoutMs": 3000,
                "customDir": root.join("missing_dir").to_string_lossy()
            }),
        )
        .expect("probe missing returns structured result");
        assert_eq!(probe_missing["status"], json!("not_found"));
        assert_eq!(probe_missing["readinessState"], json!("env_unready"));

        // 2. 拒绝非法格式与不匹配密钥
        let bad_fmt = invoke_cmd(
            &webview,
            "import_local_db_keys",
            json!({
                "request": {
                    "keyText": "not-valid-hex",
                    "customDbStorageDir": fixture.db_storage().to_string_lossy(),
                    "saveToKeychain": false
                }
            }),
        )
        .expect_err("invalid format must fail");
        assert_eq!(bad_fmt["code"], json!("KEY_INVALID_FORMAT"));
        assert_eq!(bad_fmt["state"], json!("key_missing_or_invalid"));

        let mismatch = invoke_cmd(
            &webview,
            "import_local_db_keys",
            json!({
                "request": {
                    "keyText": SYNTHETIC_KEY_64,
                    "customDbStorageDir": fixture.db_storage().to_string_lossy(),
                    "saveToKeychain": false
                }
            }),
        )
        .expect_err("wrong key must fail SQLCipher verification");
        assert_eq!(mismatch["code"], json!("KEY_MISMATCH"));
        assert_eq!(mismatch["state"], json!("key_missing_or_invalid"));

        // 3. 正确 wechat-keys.json 导入并通过真实按页 SQLCipher 校验
        let keys_json = json!({ "sns/sns.db": fixture.key_hex() }).to_string();
        let imported = invoke_cmd(
            &webview,
            "import_local_db_keys",
            json!({
                "request": {
                    "keyText": keys_json,
                    "accountDirName": "wxid_test_0001",
                    "customDbStorageDir": fixture.db_storage().to_string_lossy(),
                    "saveToKeychain": false
                }
            }),
        )
        .expect("valid wechat-keys.json must pass");
        assert_eq!(imported["state"], json!("ready"));
        assert_eq!(imported["format"], json!("per_db_json"));

        // 4. 只读加载朋友圈：确认残影 tid 过滤、本地 V2 缓存原图命中、缺失图诚实标注
        let preview = invoke_cmd(
            &webview,
            "load_sns_moments_preview",
            json!({
                "request": {
                    "accountDirName": "wxid_test_0001",
                    "customAccountDir": account_dir.to_string_lossy(),
                    "customKvcommDirs": [kvcomm_dir.to_string_lossy()],
                    "limit": 10,
                    "offset": 0,
                    "allowCloudFallback": false
                }
            }),
        )
        .expect("sns preview should succeed");
        assert_eq!(preview["filteredGhostCount"], json!(1));
        assert_eq!(preview["totalReturned"], json!(1));
        assert_eq!(preview["imageKeysDerived"], json!(true));
        let post = &preview["posts"][0];
        assert_eq!(post["tid"], json!("1002"));
        assert_eq!(post["media"][0]["available"], json!(true));
        assert_eq!(post["media"][0]["source"]["kind"], json!("local_cache"));
        assert_eq!(post["media"][0]["source"]["mt"], json!(2));
        assert_eq!(post["media"][0]["bytesLen"], json!(hd.len()));
        assert!(post["media"][0]["dataUrl"]
            .as_str()
            .is_some_and(|u| u.starts_with("data:image/jpeg;base64,")));
        assert_eq!(post["media"][1]["available"], json!(false));
        assert_eq!(
            post["media"][1]["statusLabel"],
            json!(SNS_MEDIA_UNAVAILABLE_LABEL)
        );
    }
}
