//! 线索 AI 私域助手的只读数据库层（裁剪自 WeFlow `weflow-native`）。
//!
//! [`cipher_vfs`] 和 [`sqlcipher`] 在 SQLite 按页读取时完成内存解密，绝不修改微信原库或落盘明文副本；
//! [`db::Account`] 表示单个账号的只读句柄，[`msg`]、[`contact`]、[`sns`]、[`media`]、[`stats`] 与 [`report`]
//! 提供只读领域查询；[`wcdb::Wcdb`] 为上层门面；[`windows_db_key`] 保留 MIT 许可的 Windows x64 一次取钥能力。

pub mod cipher_vfs;
pub mod contact;
pub mod credential_store;
pub mod db;
pub mod entities;
#[cfg(any(test, feature = "test-fixtures"))]
pub mod fixture;
mod kdf;
mod leaf_scan;
pub mod media;
pub mod msg;
pub mod msg_row;
pub mod quote;
pub mod report;
mod sha512x4;
mod shared_file;
pub mod sns;
pub mod sqlcipher;
pub mod stats;
pub mod wcdb;
pub mod win_wechat;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
pub mod windows_db_key;
pub mod wxkey;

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
