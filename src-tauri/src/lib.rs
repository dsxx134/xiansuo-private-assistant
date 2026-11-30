//! 线索 AI 私域助手 Tauri 2 桌面宿主层。
//!
//! 封装 `xpa-core` 与 `xpa-native` 的纯只读能力、四态运行契约以及 Windows 4.x 红/黄/绿安全版本门禁、
//! 一次取钥本机凭据持久化、纯离线只读浏览与纯硬盘图片密钥推导 IPC 命令。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::Manager;
use xpa_core::win_access::{DbKeyCapturer, WindowsWxKeyCapturer};
use xpa_native::credential_store::{default_credential_store, CredentialBackend};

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
    /// 当前平台使用的加密凭据持久化后端标识。
    pub credential_backend: String,
    /// 支持的顶层四态标识列表。
    pub supported_states: Vec<String>,
}

/// 取消一次取钥的回执结构。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelCaptureResult {
    /// 是否实际中断了正在进行中的一次取钥会话。
    pub interrupted: bool,
    /// 面向用户的状态说明。
    pub message: String,
}

/// 桌面宿主托管服务状态（不持锁跨阻塞调用，一次取钥用原子单飞标志防重入）。
pub struct AppServices {
    credential_store: Arc<dyn CredentialBackend>,
    key_capturer: Arc<dyn DbKeyCapturer>,
    capture_in_flight: Arc<AtomicBool>,
}

impl std::fmt::Debug for AppServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppServices")
            .field("credential_backend", &self.credential_store.backend_name())
            .field(
                "capture_in_flight",
                &self.capture_in_flight.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl AppServices {
    /// 生产环境默认服务组合：Windows 使用原生 Credential Manager + MIT `WxKey`。
    #[must_use]
    pub fn production() -> Self {
        Self {
            credential_store: default_credential_store(),
            key_capturer: Arc::new(WindowsWxKeyCapturer),
            capture_in_flight: Arc::new(AtomicBool::new(false)),
        }
    }

    /// 供单元测试注入受控凭据库与取钥器，避免污染宿主本机凭据库。
    #[cfg(test)]
    #[must_use]
    fn with_backends(
        credential_store: Arc<dyn CredentialBackend>,
        key_capturer: Arc<dyn DbKeyCapturer>,
    ) -> Self {
        Self {
            credential_store,
            key_capturer,
            capture_in_flight: Arc::new(AtomicBool::new(false)),
        }
    }

    /// 当前是否有一次取钥任务正在等待微信登录。
    #[must_use]
    pub fn is_capture_in_flight(&self) -> bool {
        self.capture_in_flight.load(Ordering::SeqCst)
    }

    /// 在窗口关闭或进程退出前安全中断在途取钥，并最多等待 `timeout` 直到调试器摘除硬件断点且单飞标志复位。
    pub fn shutdown_active_capture(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut interrupted = self.key_capturer.interrupt_and_wait(timeout);
        while self.capture_in_flight.load(Ordering::SeqCst) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            if !interrupted && self.key_capturer.interrupt_and_wait(remaining) {
                interrupted = true;
            }
            if self.capture_in_flight.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        interrupted || !self.capture_in_flight.load(Ordering::SeqCst)
    }
}

/// 一次取钥单飞锁守卫：无论正常结束、报错还是 panic，离开作用域时都会自动复位原子标志。
struct InFlightGuard(Arc<AtomicBool>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Tauri 2 类型化 IPC 命令集合。
pub mod commands {
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    use tauri::{AppHandle, Runtime, State};
    use xpa_core::state::{
        self, CommandError, HealthCheckResponse, RuntimeCheckInput, RuntimeEvaluation,
        RuntimeReadinessState, SessionReadySummary,
    };
    use xpa_core::win_access::{
        self, CaptureWindowsKeyRequest, CaptureWindowsKeyResult, ChatMessageItem,
        ChatSessionSummary, ContactSummary, DecryptImageRequest, DecryptImageResult,
        DeleteAccountKeyRequest, DeleteAccountKeyResult, DeriveImageKeysRequest,
        DeriveImageKeysResult, ListContactsRequest, ListMessagesRequest, ListMomentsRequest,
        ListSessionsRequest, MomentsPage, OfflineAccountRequest, OfflineSessionSummary,
        SaveAccountKeyRequest, SaveAccountKeyResult, WindowsEnvironmentProbeRequest,
        WindowsEnvironmentReport,
    };

    use crate::{AppServices, CancelCaptureResult, EngineCapabilities, InFlightGuard};

    fn map_join_error(err: &tauri::Error) -> CommandError {
        CommandError {
            code: "INTERNAL_TASK_ERROR".into(),
            state: RuntimeReadinessState::EnvUnready,
            message: format!("后台只读任务异常中止：{err}"),
            recoverable: true,
            next_action: "请重试该操作。".into(),
        }
    }

    /// 真实环境健康自检（不接受绕过门禁的测试覆盖参数）。
    #[tauri::command]
    pub fn health_check() -> HealthCheckResponse {
        state::default_host_health_check(env!("CARGO_PKG_VERSION"))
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
    pub fn get_engine_capabilities(services: State<'_, AppServices>) -> EngineCapabilities {
        let windows_db_key_supported = xpa_native::wxkey::WxKey::new()
            .map(|k| k.is_available())
            .unwrap_or(false);
        EngineCapabilities {
            product_name: "线索 AI 私域助手".into(),
            read_only_sqlcipher: true,
            pure_disk_image_keys: true,
            zero_process_injection: true,
            windows_db_key_supported,
            credential_backend: services.credential_store.backend_name().into(),
            supported_states: vec![
                "env_unready".into(),
                "version_gated".into(),
                "key_missing_or_invalid".into(),
                "ready".into(),
            ],
        }
    }

    /// 纯磁盘执行 Windows 微信 4.x 红/黄/绿版本门禁体检与本地账号发现（绝不接触微信进程）。
    ///
    /// # Errors
    ///
    /// 后台工作线程异常退出时返回结构化错误。
    #[tauri::command]
    pub async fn probe_windows_environment(
        request: Option<WindowsEnvironmentProbeRequest>,
        services: State<'_, AppServices>,
    ) -> Result<WindowsEnvironmentReport, CommandError> {
        let req = request.unwrap_or_default();
        let store = Arc::clone(&services.credential_store);
        tauri::async_runtime::spawn_blocking(move || {
            win_access::probe_windows_environment(&req, store.as_ref())
        })
        .await
        .map_err(|err| map_join_error(&err))
    }

    /// 在通过纯磁盘红/黄/绿版本门禁后执行一次取钥，并将验通后的 64 位密钥加密存入 Windows 凭据库。
    ///
    /// 同一时刻仅允许一次取钥在途，且不在锁内阻塞 UI 线程。
    ///
    /// # Errors
    ///
    /// 环境未就绪、红灯拦截、黄灯未确认或取消、并发重入、取钥失败或验库不通过时返回结构化错误。
    #[tauri::command]
    pub async fn capture_windows_db_key(
        request: Option<CaptureWindowsKeyRequest>,
        services: State<'_, AppServices>,
    ) -> Result<CaptureWindowsKeyResult, CommandError> {
        if services
            .capture_in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(CommandError {
                code: "CAPTURE_IN_PROGRESS".into(),
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                message: "当前已有一次取钥任务正在等待微信登录，请勿重复发起。".into(),
                recoverable: true,
                next_action: "请等待当前取钥完成，或先点击「取消取钥」再重试。".into(),
            });
        }
        let guard = InFlightGuard(Arc::clone(&services.capture_in_flight));
        let req = request.unwrap_or_default();
        let store = Arc::clone(&services.credential_store);
        let capturer = Arc::clone(&services.key_capturer);

        tauri::async_runtime::spawn_blocking(move || {
            let _guard = guard;
            win_access::capture_windows_db_key(&req, store.as_ref(), capturer.as_ref())
        })
        .await
        .map_err(|err| map_join_error(&err))?
    }

    /// 立即安全取消正在进行中的 Windows 一次取钥并等待调试器恢复寄存器与解除附加。
    ///
    /// # Errors
    ///
    /// 后台取消等待线程异常退出时返回结构化错误。
    #[tauri::command]
    pub async fn cancel_windows_key_capture(
        services: State<'_, AppServices>,
    ) -> Result<CancelCaptureResult, CommandError> {
        let capturer = Arc::clone(&services.key_capturer);
        let interrupted = tauri::async_runtime::spawn_blocking(move || {
            capturer.interrupt_and_wait(std::time::Duration::from_secs(3))
        })
        .await
        .map_err(|err| map_join_error(&err))?;

        Ok(CancelCaptureResult {
            interrupted,
            message: if interrupted {
                "已发送安全中断信号，已等待调试器恢复寄存器并解除对微信的临时附加。".into()
            } else {
                "当前没有运行中的一次取钥会话。".into()
            },
        })
    }

    /// 校验并加密保存手动输入的 64 位数据库密钥到本机凭据库（拒绝格式错误或解不开本地库的密钥）。
    ///
    /// # Errors
    ///
    /// 环境未就绪、密钥格式非法或解不开 `session.db` 时返回结构化错误。
    #[tauri::command]
    pub async fn save_account_db_key(
        request: SaveAccountKeyRequest,
        services: State<'_, AppServices>,
    ) -> Result<SaveAccountKeyResult, CommandError> {
        let store = Arc::clone(&services.credential_store);
        tauri::async_runtime::spawn_blocking(move || {
            win_access::save_account_db_key(&request, store.as_ref())
        })
        .await
        .map_err(|err| map_join_error(&err))?
    }

    /// 清除本机凭据库中已保存的账号密钥。
    ///
    /// # Errors
    ///
    /// 未找到目标账号或系统凭据库拒绝删除时返回结构化错误。
    #[tauri::command]
    pub async fn delete_account_db_key(
        request: Option<DeleteAccountKeyRequest>,
        services: State<'_, AppServices>,
    ) -> Result<DeleteAccountKeyResult, CommandError> {
        let req = request.unwrap_or_default();
        let store = Arc::clone(&services.credential_store);
        tauri::async_runtime::spawn_blocking(move || {
            win_access::delete_account_db_key(&req, store.as_ref())
        })
        .await
        .map_err(|err| map_join_error(&err))?
    }

    /// 使用本机凭据库中已保存的密钥以纯离线只读模式打开本地数据库并汇总数据量（关闭微信亦可工作）。
    ///
    /// # Errors
    ///
    /// 环境未就绪、缺少密钥或密钥与本地库不匹配时返回结构化错误。
    #[tauri::command]
    pub async fn open_offline_session(
        request: Option<OfflineAccountRequest>,
        services: State<'_, AppServices>,
    ) -> Result<OfflineSessionSummary, CommandError> {
        let req = request.unwrap_or_default();
        let store = Arc::clone(&services.credential_store);
        tauri::async_runtime::spawn_blocking(move || {
            win_access::open_offline_session(&req, store.as_ref())
        })
        .await
        .map_err(|err| map_join_error(&err))?
    }

    /// 纯离线只读列出联系人列表。
    ///
    /// # Errors
    ///
    /// 环境未就绪、密钥缺失/失效或读取失败时返回结构化错误。
    #[tauri::command]
    pub async fn list_contacts(
        request: Option<ListContactsRequest>,
        services: State<'_, AppServices>,
    ) -> Result<Vec<ContactSummary>, CommandError> {
        let req = request.unwrap_or_default();
        let store = Arc::clone(&services.credential_store);
        tauri::async_runtime::spawn_blocking(move || {
            win_access::list_contacts(&req, store.as_ref())
        })
        .await
        .map_err(|err| map_join_error(&err))?
    }

    /// 纯离线只读列出最近聊天会话列表。
    ///
    /// # Errors
    ///
    /// 环境未就绪、密钥缺失/失效或读取失败时返回结构化错误。
    #[tauri::command]
    pub async fn list_sessions(
        request: Option<ListSessionsRequest>,
        services: State<'_, AppServices>,
    ) -> Result<Vec<ChatSessionSummary>, CommandError> {
        let req = request.unwrap_or_default();
        let store = Arc::clone(&services.credential_store);
        tauri::async_runtime::spawn_blocking(move || {
            win_access::list_sessions(&req, store.as_ref())
        })
        .await
        .map_err(|err| map_join_error(&err))?
    }

    /// 纯离线只读分页读取指定会话的聊天消息。
    ///
    /// # Errors
    ///
    /// 参数非法、环境未就绪、密钥缺失/失效或读取失败时返回结构化错误。
    #[tauri::command]
    pub async fn list_messages(
        request: ListMessagesRequest,
        services: State<'_, AppServices>,
    ) -> Result<Vec<ChatMessageItem>, CommandError> {
        let store = Arc::clone(&services.credential_store);
        tauri::async_runtime::spawn_blocking(move || {
            win_access::list_messages(&request, store.as_ref())
        })
        .await
        .map_err(|err| map_join_error(&err))?
    }

    /// 纯离线只读分页读取朋友圈动态。
    ///
    /// # Errors
    ///
    /// 环境未就绪、密钥缺失/失效或读取失败时返回结构化错误。
    #[tauri::command]
    pub async fn list_moments(
        request: Option<ListMomentsRequest>,
        services: State<'_, AppServices>,
    ) -> Result<MomentsPage, CommandError> {
        let req = request.unwrap_or_default();
        let store = Arc::clone(&services.credential_store);
        tauri::async_runtime::spawn_blocking(move || {
            win_access::list_moments(&req, store.as_ref())
        })
        .await
        .map_err(|err| map_join_error(&err))?
    }

    /// 纯硬盘推导图片 XOR + AES 密钥并加密存入本机凭据库（零进程接触、零注入）。
    ///
    /// # Errors
    ///
    /// 缺少 `kvcomm` 目录或 V2 缩略图样本、校验失败或存储失败时返回结构化错误。
    #[tauri::command]
    pub async fn derive_image_keys(
        request: Option<DeriveImageKeysRequest>,
        services: State<'_, AppServices>,
    ) -> Result<DeriveImageKeysResult, CommandError> {
        let req = request.unwrap_or_default();
        let store = Arc::clone(&services.credential_store);
        tauri::async_runtime::spawn_blocking(move || {
            win_access::derive_account_image_keys(&req, store.as_ref())
        })
        .await
        .map_err(|err| map_join_error(&err))?
    }

    /// 纯内存只读解密账号目录内的 `.dat` 图片（绝不修改微信原文件、拒绝越界路径）。
    ///
    /// # Errors
    ///
    /// 路径越界、缺少图片密钥或文件解密失败时返回结构化错误。
    #[tauri::command]
    pub async fn decrypt_image_file(
        request: DecryptImageRequest,
        services: State<'_, AppServices>,
    ) -> Result<DecryptImageResult, CommandError> {
        let store = Arc::clone(&services.credential_store);
        tauri::async_runtime::spawn_blocking(move || {
            win_access::decrypt_account_image(&request, store.as_ref())
        })
        .await
        .map_err(|err| map_join_error(&err))?
    }

    /// 当以 `--verify-ipc` 实窗双路验真模式启动时，前端在真实 WebView 中调用完真实 IPC 后回传结果并退出窗口。
    #[tauri::command]
    pub fn report_ipc_verification<R: Runtime>(app: AppHandle<R>, report_json: String, ok: bool) {
        println!("XPA_IPC_VERIFY_RESULT={report_json}");
        app.exit(if ok { 0 } else { 2 });
    }
}

/// 构建带已注册 IPC 命令与托管服务的 Tauri Builder。
///
/// 仅在 `--verify-ipc` 实窗双路验真模式下额外注册 `report_ipc_verification`（其内部会调用 `app.exit`），
/// 避免普通运行模式下渲染层误触退出命令。
fn configure_builder_with_services<R: tauri::Runtime>(
    builder: tauri::Builder<R>,
    services: AppServices,
    verify_ipc_mode: bool,
) -> tauri::Builder<R> {
    let builder = builder.manage(services);
    if verify_ipc_mode {
        builder.invoke_handler(tauri::generate_handler![
            commands::health_check,
            commands::evaluate_runtime_state,
            commands::validate_session_request,
            commands::get_engine_capabilities,
            commands::probe_windows_environment,
            commands::capture_windows_db_key,
            commands::cancel_windows_key_capture,
            commands::save_account_db_key,
            commands::delete_account_db_key,
            commands::open_offline_session,
            commands::list_contacts,
            commands::list_sessions,
            commands::list_messages,
            commands::list_moments,
            commands::derive_image_keys,
            commands::decrypt_image_file,
            commands::report_ipc_verification,
        ])
    } else {
        builder.invoke_handler(tauri::generate_handler![
            commands::health_check,
            commands::evaluate_runtime_state,
            commands::validate_session_request,
            commands::get_engine_capabilities,
            commands::probe_windows_environment,
            commands::capture_windows_db_key,
            commands::cancel_windows_key_capture,
            commands::save_account_db_key,
            commands::delete_account_db_key,
            commands::open_offline_session,
            commands::list_contacts,
            commands::list_sessions,
            commands::list_messages,
            commands::list_moments,
            commands::derive_image_keys,
            commands::decrypt_image_file,
        ])
    }
}

/// 桌面端入口函数。
///
/// 传入 `--verify-ipc` 时会正常创建真实桌面窗口并在真实 WebView 加载完成后，通过真实
/// `window.__TAURI_INTERNALS__.invoke` 依次调用 `health_check`、`probe_windows_environment`（纯磁盘零接触进程）
/// 与 `validate_session_request`（未就绪/无效参数拦截路），打印原始 JSON 结果后自动退出。
pub fn run() {
    let verify_ipc_mode = std::env::args().any(|arg| arg == "--verify-ipc");

    let builder = configure_builder_with_services(
        tauri::Builder::default(),
        AppServices::production(),
        verify_ipc_mode,
    );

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
                      const winProbe = await invoke('probe_windows_environment', { request: {} });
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
                        winProbe &&
                        winProbe.processTouched === false &&
                        winProbe.readOnlyMode === true &&
                        typeof winProbe.state === 'string' &&
                        unreadyError &&
                        unreadyError.code === 'ENV_UNREADY' &&
                        unreadyError.state === 'env_unready' &&
                        invalidParamError &&
                        invalidParamError.code === 'INVALID_ARGUMENTS'
                      );
                      const sanitizedWinProbe = winProbe ? {
                        platform: winProbe.platform,
                        state: winProbe.state,
                        wechatInstalled: winProbe.wechatInstalled,
                        dataDirExists: winProbe.dataDirExists,
                        versionGate: winProbe.versionGate,
                        versionSource: winProbe.versionSource,
                        processTouched: winProbe.processTouched,
                        readOnlyMode: winProbe.readOnlyMode,
                        storageBackend: winProbe.storageBackend,
                        accountCount: Array.isArray(winProbe.accounts) ? winProbe.accounts.length : 0,
                        kvcommDirsFound: winProbe.kvcommDirsFound
                      } : null;
                      await invoke('report_ipc_verification', {
                        reportJson: JSON.stringify({
                          rootRendered,
                          health,
                          capabilities,
                          winProbe: sanitizedWinProbe,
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
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_title("线索 AI 私域助手（IPC 双路自检中）");
            }
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(20));
                eprintln!("XPA_IPC_VERIFY_TIMEOUT=20s");
                handle.exit(3);
            });
            Ok(())
        })
    } else {
        builder
    };

    match builder.build(tauri::generate_context!()) {
        Ok(app) => {
            app.run(|app_handle, event| {
                if matches!(
                    event,
                    tauri::RunEvent::WindowEvent {
                        event: tauri::WindowEvent::CloseRequested { .. },
                        ..
                    } | tauri::RunEvent::ExitRequested { .. }
                        | tauri::RunEvent::Exit
                ) {
                    let services = app_handle.state::<AppServices>();
                    if services.is_capture_in_flight() {
                        let _ = services.shutdown_active_capture(Duration::from_secs(5));
                    }
                }
            });
        }
        Err(err) => {
            eprintln!("failed to build Xiansuo Private Assistant: {err}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use serde_json::{json, Value};
    use tauri::ipc::{CallbackFn, InvokeBody};
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, INVOKE_KEY};
    use tauri::webview::InvokeRequest;
    use tauri::Url;
    use xpa_core::decrypt::parse_aes_key;
    use xpa_core::keys::derive_image_keys;
    use xpa_core::state::{CommandError, RuntimeReadinessState};
    use xpa_core::win_access::DbKeyCapturer;
    use xpa_native::credential_store::{CredentialBackend, MemoryCredentialStore};
    use xpa_native::fixture::{ContactSpec, Fixture, MsgSpec, SessionSpec, SnsPostSpec, TestDir};

    use super::*;

    const SYNTHETIC_KEY_64: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    struct MockCapturer {
        calls: Arc<AtomicUsize>,
        result: Result<String, CommandError>,
    }

    impl DbKeyCapturer for MockCapturer {
        fn capture(&self, _pid: Option<u32>, _timeout: Duration) -> Result<String, CommandError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.result.clone()
        }
    }

    fn build_test_app() -> tauri::App<tauri::test::MockRuntime> {
        let store = Arc::new(MemoryCredentialStore::new());
        let capturer = Arc::new(MockCapturer {
            calls: Arc::new(AtomicUsize::new(0)),
            result: Ok(SYNTHETIC_KEY_64.to_string()),
        });
        configure_builder_with_services(
            mock_builder(),
            AppServices::with_backends(store, capturer),
            false,
        )
        .build(mock_context(noop_assets()))
        .expect("mock tauri app should build")
    }

    fn build_test_app_with(
        store: Arc<dyn CredentialBackend>,
        capturer: Arc<dyn DbKeyCapturer>,
    ) -> tauri::App<tauri::test::MockRuntime> {
        configure_builder_with_services(
            mock_builder(),
            AppServices::with_backends(store, capturer),
            false,
        )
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

    fn create_install_dir(subdir: &str, binary_name: &str) -> TestDir {
        let dir = TestDir::new("xpa-tauri-install");
        std::fs::create_dir_all(dir.join(subdir)).expect("mkdir");
        std::fs::write(dir.join(subdir).join(binary_name), b"synthetic").expect("write bin");
        dir
    }

    fn make_v2_jpeg_dat(code: u32, wxid: &str) -> Vec<u8> {
        let mut jpeg = Vec::new();
        let encoder = jpeg_encoder::Encoder::new(&mut jpeg, 85);
        encoder
            .encode(&[64u8; 4 * 4 * 3], 4, 4, jpeg_encoder::ColorType::Rgb)
            .expect("jpeg encode");

        let (xor_key, aes_hex) = derive_image_keys(u64::from(code), wxid);
        let aes_key = parse_aes_key(&aes_hex).expect("valid aes");
        let aes_plain_len = jpeg.len().min(64);
        let pad_len = 16 - (aes_plain_len % 16);
        let mut padded = jpeg[..aes_plain_len].to_vec();
        #[expect(clippy::cast_possible_truncation, reason = "pad_len 范围 1..=16")]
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
        dat.extend_from_slice(&i32::try_from(aes_plain_len).expect("i32").to_le_bytes());
        dat.extend_from_slice(&i32::try_from(xor_len).expect("i32").to_le_bytes());
        dat.push(1);
        dat.extend_from_slice(&aes_cipher);
        dat.extend_from_slice(middle);
        dat.extend_from_slice(&tail_xored);
        dat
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
        assert!(caps["credentialBackend"].is_string());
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
    fn ipc_windows_s2_end_to_end_four_states_offline_reads_and_image_decryption() {
        // 构造真实加密 SQLCipher 合成账号与纯硬盘图片样本
        let root = TestDir::new("xpa-tauri-s2-fx");
        let fx = Fixture::new(&root, "wxid_demo_1a2b");
        let fixture_key_hex = fx.key_hex();
        fx.session_db(&[SessionSpec {
            username: "wxid_alice",
            summary: "离线单聊验证消息",
            last_timestamp: 1_700_100_200,
            unread: 1,
            last_msg_type: 1,
        }]);
        fx.contact_db(
            &[
                ContactSpec {
                    remark: "客户张总",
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
                    MsgSpec::text(1, "wxid_alice", 1_700_100_100, "你好，想了解私域助手"),
                    MsgSpec::text(2, "wxid_demo", 1_700_100_200, "全程纯本地只读，关闭微信也能用"),
                ],
            )],
        );
        fx.sns_db(&[SnsPostSpec {
            tid: 888_001,
            user: "wxid_alice",
            create_time: 1_700_100_300,
            desc: "今日复盘：本地离线朋友圈测试",
            kind: 1,
            media: 1,
            likes: &[("wxid_bob", "Bob")],
            extra: "",
        }]);

        let store = Arc::new(MemoryCredentialStore::new());
        let store_for_tamper = Arc::clone(&store);
        let capture_calls = Arc::new(AtomicUsize::new(0));
        let capturer = Arc::new(MockCapturer {
            calls: Arc::clone(&capture_calls),
            result: Ok(fixture_key_hex.clone()),
        });
        let app = build_test_app_with(store, capturer);
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .expect("mock webview");

        let code = 20_261_130_u32;
        let dat_bytes = make_v2_jpeg_dat(code, "wxid_demo_1a2b");
        let img_rel = PathBuf::from("msg/attach/test_img_t.dat");
        let img_abs = fx.account_dir.join(&img_rel);
        std::fs::create_dir_all(img_abs.parent().expect("parent")).expect("mkdir");
        std::fs::write(&img_abs, &dat_bytes).expect("write dat");

        let kvcomm = TestDir::new("xpa-tauri-s2-kvcomm");
        std::fs::write(kvcomm.join(format!("key_{code}_0.statistic")), b"").expect("write kv");

        let data_dir = fx.root.to_string_lossy().to_string();
        let kv_dir = kvcomm.to_string_lossy().to_string();
        let empty_dir = TestDir::new("xpa-tauri-empty");
        let empty_str = empty_dir.to_string_lossy().to_string();

        // ── 状态 1：env_unready（未检测到微信目录/程序） ──
        let probe_unready = invoke_cmd(
            &webview,
            "probe_windows_environment",
            json!({ "request": { "installDir": empty_str, "dataDir": empty_str } }),
        )
        .expect("probe env_unready");
        assert_eq!(probe_unready["state"], json!("env_unready"));
        assert_eq!(probe_unready["processTouched"], json!(false));

        let cap_unready = invoke_cmd(
            &webview,
            "capture_windows_db_key",
            json!({ "request": { "installDir": empty_str, "dataDir": empty_str } }),
        )
        .expect_err("capture must reject env_unready");
        assert_eq!(cap_unready["code"], json!("ENV_UNREADY"));
        assert_eq!(cap_unready["state"], json!("env_unready"));
        assert_eq!(capture_calls.load(Ordering::SeqCst), 0);

        // ── 状态 2：version_gated（红灯拦截 + 黄灯取消 + 黄灯确认放行） ──
        let red_dir = create_install_dir("[3.9.12.15]", "WeChatWin.dll");
        let red_str = red_dir.to_string_lossy().to_string();
        let probe_red = invoke_cmd(
            &webview,
            "probe_windows_environment",
            json!({ "request": { "installDir": red_str, "dataDir": data_dir } }),
        )
        .expect("probe red");
        assert_eq!(probe_red["state"], json!("version_gated"));
        assert_eq!(probe_red["versionGate"]["level"], json!("red"));
        assert_eq!(probe_red["processTouched"], json!(false));

        let cap_red = invoke_cmd(
            &webview,
            "capture_windows_db_key",
            json!({
                "request": {
                    "installDir": red_str,
                    "dataDir": data_dir,
                    "yellowRiskAcknowledged": true
                }
            }),
        )
        .expect_err("red version must always be blocked");
        assert_eq!(cap_red["code"], json!("VERSION_BLOCKED"));
        assert_eq!(cap_red["state"], json!("version_gated"));
        assert_eq!(capture_calls.load(Ordering::SeqCst), 0);

        let yellow_dir = create_install_dir("4.1.5.0", "Weixin.dll");
        let yellow_str = yellow_dir.to_string_lossy().to_string();
        let probe_yellow = invoke_cmd(
            &webview,
            "probe_windows_environment",
            json!({ "request": { "installDir": yellow_str, "dataDir": data_dir } }),
        )
        .expect("probe yellow");
        assert_eq!(probe_yellow["state"], json!("version_gated"));
        assert_eq!(probe_yellow["versionGate"]["level"], json!("yellow"));
        assert_eq!(probe_yellow["versionGate"]["requiresConfirmation"], json!(true));
        assert_eq!(probe_yellow["processTouched"], json!(false));

        let cap_yellow_cancel = invoke_cmd(
            &webview,
            "capture_windows_db_key",
            json!({
                "request": {
                    "installDir": yellow_str,
                    "dataDir": data_dir,
                    "userCancelled": true
                }
            }),
        )
        .expect_err("yellow cancel must abort without touching process");
        assert_eq!(cap_yellow_cancel["code"], json!("USER_CANCELLED"));
        assert_eq!(cap_yellow_cancel["state"], json!("version_gated"));
        assert_eq!(capture_calls.load(Ordering::SeqCst), 0);

        // ── 状态 3：key_missing_or_invalid（未取钥 / 手动写入错误密钥校验失败） ──
        let green_dir = create_install_dir("4.0.3.22", "Weixin.dll");
        let green_str = green_dir.to_string_lossy().to_string();
        let probe_no_key = invoke_cmd(
            &webview,
            "probe_windows_environment",
            json!({
                "request": {
                    "installDir": green_str,
                    "dataDir": data_dir,
                    "kvcommDirs": [kv_dir]
                }
            }),
        )
        .expect("probe key_missing");
        assert_eq!(probe_no_key["state"], json!("key_missing_or_invalid"));
        assert_eq!(probe_no_key["versionGate"]["level"], json!("green"));
        assert_eq!(probe_no_key["kvcommDirsFound"], json!(1));

        let open_no_key = invoke_cmd(
            &webview,
            "open_offline_session",
            json!({ "request": { "dataDir": data_dir } }),
        )
        .expect_err("missing key must fail");
        assert_eq!(open_no_key["code"], json!("KEY_MISSING"));
        assert_eq!(open_no_key["state"], json!("key_missing_or_invalid"));

        let wrong_key = "aa".repeat(32);
        let save_wrong = invoke_cmd(
            &webview,
            "save_account_db_key",
            json!({
                "request": {
                    "dataDir": data_dir,
                    "dbKeyHex": wrong_key
                }
            }),
        )
        .expect_err("wrong 64-hex key must fail session.db verification");
        assert_eq!(save_wrong["code"], json!("KEY_VERIFICATION_FAILED"));
        assert_eq!(save_wrong["state"], json!("key_missing_or_invalid"));
        assert!(!save_wrong["message"].as_str().unwrap_or("").contains(&wrong_key));

        // ── 黄灯确认放行 → 一次取钥落库 → 状态 4：ready（纯离线只读 + 纯硬盘图片解密） ──
        let cap_yellow_ok = invoke_cmd(
            &webview,
            "capture_windows_db_key",
            json!({
                "request": {
                    "installDir": yellow_str,
                    "dataDir": data_dir,
                    "yellowRiskAcknowledged": true
                }
            }),
        )
        .expect("yellow acknowledged capture succeeds");
        assert_eq!(capture_calls.load(Ordering::SeqCst), 1);
        assert_eq!(cap_yellow_ok["state"], json!("ready"));
        assert_eq!(cap_yellow_ok["verifiedOffline"], json!(true));
        assert_eq!(cap_yellow_ok["processDetached"], json!(true));
        assert_eq!(cap_yellow_ok["keyHexLength"], json!(64));
        // 绝不向前端回显密钥原文
        assert!(!cap_yellow_ok.to_string().contains(&fixture_key_hex));

        // B5：黄灯版本完成一次取钥并模拟重启（yellowRiskAcknowledged=false）后，纯离线体检应直接返回 ready，
        // 同时保留黄灯提示；且若再次发起取钥未勾选黄灯确认，仍严格拦截。
        let probe_yellow_offline = invoke_cmd(
            &webview,
            "probe_windows_environment",
            json!({
                "request": {
                    "installDir": yellow_str,
                    "dataDir": data_dir,
                    "kvcommDirs": [kv_dir],
                    "yellowRiskAcknowledged": false
                }
            }),
        )
        .expect("probe yellow offline restart");
        assert_eq!(probe_yellow_offline["state"], json!("ready"));
        assert_eq!(probe_yellow_offline["versionGate"]["level"], json!("yellow"));
        assert_eq!(
            probe_yellow_offline["versionGate"]["requiresConfirmation"],
            json!(true)
        );
        assert_eq!(probe_yellow_offline["processTouched"], json!(false));

        let recapture_without_ack = invoke_cmd(
            &webview,
            "capture_windows_db_key",
            json!({
                "request": {
                    "installDir": yellow_str,
                    "dataDir": data_dir,
                    "yellowRiskAcknowledged": false
                }
            }),
        )
        .expect_err("re-capture on yellow version without ack must still be gated");
        assert_eq!(
            recapture_without_ack["code"],
            json!("VERSION_CONFIRMATION_REQUIRED")
        );
        assert_eq!(recapture_without_ack["state"], json!("version_gated"));
        assert_eq!(capture_calls.load(Ordering::SeqCst), 1);

        let probe_ready = invoke_cmd(
            &webview,
            "probe_windows_environment",
            json!({
                "request": {
                    "installDir": green_str,
                    "dataDir": data_dir,
                    "kvcommDirs": [kv_dir]
                }
            }),
        )
        .expect("probe ready");
        assert_eq!(probe_ready["state"], json!("ready"));
        assert_eq!(probe_ready["processTouched"], json!(false));

        let offline = invoke_cmd(
            &webview,
            "open_offline_session",
            json!({ "request": { "dataDir": data_dir } }),
        )
        .expect("offline session opens without WeChat running");
        assert_eq!(offline["state"], json!("ready"));
        assert_eq!(offline["offlineVerified"], json!(true));
        assert_eq!(offline["processTouched"], json!(false));
        assert_eq!(offline["contactCount"], json!(2));
        assert_eq!(offline["sessionCount"], json!(1));
        assert_eq!(offline["momentCount"], json!(1));

        let contacts = invoke_cmd(
            &webview,
            "list_contacts",
            json!({ "request": { "dataDir": data_dir } }),
        )
        .expect("list_contacts");
        assert_eq!(contacts.as_array().map(Vec::len), Some(2));
        assert_eq!(contacts[0]["displayName"], json!("客户张总"));

        let sessions = invoke_cmd(
            &webview,
            "list_sessions",
            json!({ "request": { "dataDir": data_dir } }),
        )
        .expect("list_sessions");
        assert_eq!(sessions.as_array().map(Vec::len), Some(1));
        assert_eq!(sessions[0]["username"], json!("wxid_alice"));

        let messages = invoke_cmd(
            &webview,
            "list_messages",
            json!({ "request": { "dataDir": data_dir, "sessionId": "wxid_alice" } }),
        )
        .expect("list_messages");
        assert_eq!(messages.as_array().map(Vec::len), Some(2));

        let moments = invoke_cmd(
            &webview,
            "list_moments",
            json!({ "request": { "dataDir": data_dir } }),
        )
        .expect("list_moments");
        assert_eq!(moments["totalReturned"], json!(1));
        assert_eq!(moments["offlineOnly"], json!(true));
        assert_eq!(moments["processTouched"], json!(false));
        assert_eq!(
            moments["posts"][0]["contentDesc"],
            json!("今日复盘：本地离线朋友圈测试")
        );

        // 纯硬盘图片密钥推导 + 纯内存解密（不修改原 .dat 文件）
        let img_derived = invoke_cmd(
            &webview,
            "derive_image_keys",
            json!({
                "request": {
                    "dataDir": data_dir,
                    "kvcommDirs": [kv_dir]
                }
            }),
        )
        .expect("derive_image_keys");
        assert_eq!(img_derived["verified"], json!(true));
        assert_eq!(img_derived["xorVerified"], json!(true));
        assert_eq!(img_derived["storedInVault"], json!(true));
        assert_eq!(img_derived["processTouched"], json!(false));

        let img_dec = invoke_cmd(
            &webview,
            "decrypt_image_file",
            json!({
                "request": {
                    "dataDir": data_dir,
                    "imagePath": img_rel.to_string_lossy(),
                    "includePreviewDataUrl": true
                }
            }),
        )
        .expect("decrypt_image_file");
        assert_eq!(img_dec["ext"], json!(".jpg"));
        assert_eq!(img_dec["mimeType"], json!("image/jpeg"));
        assert_eq!(img_dec["verifiedMagic"], json!(true));
        assert_eq!(img_dec["sourceUntouched"], json!(true));
        assert_eq!(img_dec["processTouched"], json!(false));
        assert!(img_dec["previewDataUrl"]
            .as_str()
            .is_some_and(|u| u.starts_with("data:image/jpeg;base64,")));
        assert_eq!(std::fs::read(&img_abs).expect("read dat"), dat_bytes);

        // 目录越界解密必须被结构化拒绝
        let outside_dir = TestDir::new("xpa-tauri-outside");
        let outside_img = outside_dir.join("outside.dat");
        std::fs::write(&outside_img, b"nope").expect("write outside");
        let traversal = invoke_cmd(
            &webview,
            "decrypt_image_file",
            json!({
                "request": {
                    "dataDir": data_dir,
                    "imagePath": outside_img.to_string_lossy()
                }
            }),
        )
        .expect_err("path traversal must be rejected");
        assert_eq!(traversal["code"], json!("INVALID_ARGUMENTS"));

        // 清除凭据后立即回退为 key_missing_or_invalid
        let deleted = invoke_cmd(
            &webview,
            "delete_account_db_key",
            json!({ "request": { "dataDir": data_dir } }),
        )
        .expect("delete key");
        assert_eq!(deleted["deleted"], json!(true));
        assert_eq!(deleted["state"], json!("key_missing_or_invalid"));

        let after_delete = invoke_cmd(
            &webview,
            "open_offline_session",
            json!({ "request": { "dataDir": data_dir } }),
        )
        .expect_err("after delete must reject with KEY_MISSING");
        assert_eq!(after_delete["code"], json!("KEY_MISSING"));
        assert_eq!(after_delete["state"], json!("key_missing_or_invalid"));

        // 模拟外部手动向凭据库写入不匹配的 64 位密钥，验证离线打开与体检均返回 KEY_VERIFICATION_FAILED
        let fingerprint = probe_ready["accounts"][0]["accountFingerprint"]
            .as_str()
            .expect("accountFingerprint");
        let target = format!("xiansuo-private-assistant/account/{fingerprint}");
        let tampered_payload = format!(
            r#"{{"version":1,"dbKeyHex":"{}"}}"#,
            "bb".repeat(32)
        );
        store_for_tamper
            .save(&target, tampered_payload.as_bytes())
            .expect("write tampered vault entry");
        let probe_tampered = invoke_cmd(
            &webview,
            "probe_windows_environment",
            json!({ "request": { "installDir": green_str, "dataDir": data_dir } }),
        )
        .expect("probe tampered");
        assert_eq!(probe_tampered["state"], json!("key_missing_or_invalid"));
        let open_tampered = invoke_cmd(
            &webview,
            "open_offline_session",
            json!({ "request": { "dataDir": data_dir } }),
        )
        .expect_err("tampered vault key must fail verification");
        assert_eq!(open_tampered["code"], json!("KEY_VERIFICATION_FAILED"));
        assert_eq!(open_tampered["state"], json!("key_missing_or_invalid"));

        // 取消命令在空闲态安全返回
        let cancel_idle = invoke_cmd(&webview, "cancel_windows_key_capture", json!({}))
            .expect("cancel_windows_key_capture ok");
        assert_eq!(cancel_idle["interrupted"], json!(false));
    }

    struct BlockingCapturer {
        started: Arc<AtomicBool>,
        cancelled: Arc<AtomicBool>,
        detached: Arc<AtomicBool>,
    }

    impl DbKeyCapturer for BlockingCapturer {
        fn capture(&self, _pid: Option<u32>, timeout: Duration) -> Result<String, CommandError> {
            self.started.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + timeout;
            while !self.cancelled.load(Ordering::SeqCst) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            self.detached.store(true, Ordering::SeqCst);
            Err(CommandError {
                code: "USER_CANCELLED".into(),
                state: RuntimeReadinessState::KeyMissingOrInvalid,
                message: "已安全中断本次取钥并恢复调试寄存器。".into(),
                recoverable: true,
                next_action: "可重新发起一次取钥。".into(),
            })
        }

        fn interrupt_and_wait(&self, timeout: Duration) -> bool {
            if !self.started.load(Ordering::SeqCst) || self.detached.load(Ordering::SeqCst) {
                return false;
            }
            self.cancelled.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + timeout;
            while !self.detached.load(Ordering::SeqCst) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            self.detached.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn shutdown_interrupts_in_flight_capture_and_resets_flag() {
        let store = Arc::new(MemoryCredentialStore::new());
        let started = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        let detached = Arc::new(AtomicBool::new(false));
        let capturer = Arc::new(BlockingCapturer {
            started: Arc::clone(&started),
            cancelled: Arc::clone(&cancelled),
            detached: Arc::clone(&detached),
        });

        let green_dir = create_install_dir("4.0.3.22", "Weixin.dll");
        let green_str = green_dir.to_string_lossy().to_string();
        let app = build_test_app_with(store, capturer);
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .expect("mock webview");

        let handle = app.handle().clone();
        let worker = std::thread::spawn(move || {
            let wv = handle.get_webview_window("main").expect("main webview");
            invoke_cmd(
                &wv,
                "capture_windows_db_key",
                json!({
                    "request": {
                        "installDir": green_str,
                        "timeoutSecs": 30
                    }
                }),
            )
        });

        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while !started.load(Ordering::SeqCst) && Instant::now() < wait_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(started.load(Ordering::SeqCst), "capture should have started");

        let services = app.state::<AppServices>();
        assert!(services.is_capture_in_flight());

        // B2：模拟 GUI 窗口关闭 / 宿主退出前同步中断取钥并等待解除附加与单飞标志复位
        assert!(services.shutdown_active_capture(Duration::from_secs(3)));
        assert!(cancelled.load(Ordering::SeqCst));
        assert!(detached.load(Ordering::SeqCst));
        assert!(!services.is_capture_in_flight());

        let err = worker
            .join()
            .expect("capture worker joins")
            .expect_err("interrupted capture returns structured cancel error");
        assert_eq!(err["code"], json!("USER_CANCELLED"));
        let _ = webview;
    }
}
