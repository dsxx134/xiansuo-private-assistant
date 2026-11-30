//! 线索 AI 私域助手的核心业务与只读解析层。
//!
//! 本 crate 汇总从 WeFlow 裁剪迁入的纯离线只读解析能力（消息解析、朋友圈 XML 与媒体解密、
//! 纯硬盘 `kvcomm` 图片密钥推导、V1/V2 `.dat` 与 WXGF HEVC 解码）以及本产品的四态运行契约（[`state`]）。

pub mod api;
pub mod chat_msg;
pub mod contract;
pub mod decrypt;
pub mod error;
pub mod hevc;
pub mod image;
pub mod image_keys;
pub mod isaac64;
mod jpeg;
pub mod keys;
pub mod macos_access;
pub mod message;
pub mod num;
pub mod sns;
pub mod sns_media;
pub mod state;
pub mod xml;

pub use error::{AppError, AppResult};

/// 导出与导入 SQLCipher 页密钥，避免重复派生。
pub mod page_keys {
    pub use xpa_native::sqlcipher::{export_keys, import_keys};
}

/// 性质测试配置：跑 `cases` 个用例，设了 `PROPTEST_CASES` 时按它的数目跑；不往源码树写回归文件。
#[cfg(test)]
pub(crate) fn property_cases(cases: u32) -> proptest::test_runner::Config {
    let mut config = proptest::test_runner::Config::default();
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = cases;
    }
    config.failure_persistence = None;
    config
}
