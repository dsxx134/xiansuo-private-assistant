//! 线索 AI 私域助手 Tauri 2 桌面宿主层。
//!
//! 封装 `xpa-core` 与 `xpa-native` 的纯只读能力与四态运行契约，向前端提供类型化 IPC 命令。

use serde::Serialize;
use tauri::Manager;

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
    /// 支持的顶层四态标识列表。
    pub supported_states: Vec<String>,
}

/// Tauri 2 类型化 IPC 命令集合。
pub mod commands {
    use tauri::{AppHandle, Runtime};
    use xpa_core::state::{
        self, CommandError, HealthCheckResponse, RuntimeCheckInput, RuntimeEvaluation,
        SessionReadySummary,
    };

    use crate::EngineCapabilities;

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
            supported_states: vec![
                "env_unready".into(),
                "version_gated".into(),
                "key_missing_or_invalid".into(),
                "ready".into(),
            ],
        }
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
    if verify_ipc_mode {
        builder.invoke_handler(tauri::generate_handler![
            commands::health_check,
            commands::evaluate_runtime_state,
            commands::validate_session_request,
            commands::get_engine_capabilities,
            commands::report_ipc_verification,
        ])
    } else {
        builder.invoke_handler(tauri::generate_handler![
            commands::health_check,
            commands::evaluate_runtime_state,
            commands::validate_session_request,
            commands::get_engine_capabilities,
        ])
    }
}

/// 桌面端入口函数。
///
/// 传入 `--verify-ipc` 时会正常创建真实桌面窗口并在真实 WebView 加载完成后，通过真实
/// `window.__TAURI_INTERNALS__.invoke` 依次调用 `health_check`（成功路）与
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
                std::thread::sleep(std::time::Duration::from_secs(20));
                eprintln!("XPA_IPC_VERIFY_TIMEOUT=20s");
                handle.exit(3);
            });
            Ok(())
        })
    } else {
        builder
    };

    if let Err(err) = builder.run(tauri::generate_context!()) {
        eprintln!("failed to run Xiansuo Private Assistant: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use tauri::ipc::{CallbackFn, InvokeBody};
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, INVOKE_KEY};
    use tauri::webview::InvokeRequest;
    use tauri::Url;
    use xpa_core::state::RuntimeReadinessState;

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
}
