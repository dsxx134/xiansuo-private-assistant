//! 线索 AI 私域助手桌面端主入口。
// 在 Windows 正式发布版下隐藏额外控制台窗口，调试与 `--verify-ipc` 保留标准输出便于诊断。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    xiansuo_private_assistant_lib::run();
}
