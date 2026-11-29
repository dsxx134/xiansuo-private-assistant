//! Tauri 2 桌面端构建脚本。

use std::env;
use std::fs;
use std::path::Path;

const WINDOWS_COMMON_CONTROLS_MANIFEST: &str = r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
</assembly>
"#;

fn main() {
    let is_windows_msvc = env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");

    if !is_windows_msvc {
        tauri_build::build();
        return;
    }

    // Tauri 2.12.x (`tauri-build 2.7.x`) 仅对 `[[bin]]` 链接包含清单的 `resource.lib`，
    // 导致 Windows MSVC 上 `cargo test --lib` 测试二进制缺少 Common-Controls v6 清单而报
    // `STATUS_ENTRYPOINT_NOT_FOUND`（`TaskDialogIndirect`）。
    // 此处让 `tauri-build` 继续为 `[[bin]]` 嵌入图标与版本信息（不含重复清单），
    // 再通过链接器 `/MANIFEST:EMBED` 为二进制与测试目标统一嵌入同等 Common-Controls v6 清单。
    let attrs = tauri_build::Attributes::new()
        .windows_attributes(tauri_build::WindowsAttributes::new_without_app_manifest());
    if let Err(err) = tauri_build::try_build(attrs) {
        panic!("failed to run tauri-build: {err:#}");
    }

    let out_dir = match env::var("OUT_DIR") {
        Ok(dir) => dir,
        Err(err) => panic!("OUT_DIR not set by Cargo: {err}"),
    };
    let manifest_path = Path::new(&out_dir).join("xpa-app.manifest");
    if let Err(err) = fs::write(&manifest_path, WINDOWS_COMMON_CONTROLS_MANIFEST) {
        panic!(
            "failed to write Windows app manifest to {}: {err}",
            manifest_path.display()
        );
    }
    println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
    println!(
        "cargo:rustc-link-arg=/MANIFESTINPUT:{}",
        manifest_path.display()
    );
}
