//! 朋友圈双通道原图还原引擎（全员通用动态算法，绝不硬编码任何账号或固定密钥）：
//!
//! 1. **第一通道（离线本地缓存优先）**：在账号 `Sns/Img/` 缓存目录下，按索引键
//!    `md5("{tl_id}_{media_id}_{mt}")` 依次尝试 `mt = 2, 6, 1`；对 `\x07\x08V2` 头缓存使用
//!    当前账号纯硬盘 `kvcomm` 动态推导出的 16 字节 AES-128-ECB 密钥解密前 1024 字节 +
//!    尾段对应 XOR 解密，并截断至 JPEG 尾标 `FF D9` 还原高清原图；
//! 2. **第二通道（云端兜底）**：本地无缓存时再尝试通过微信媒体白名单域名拉取云端原图并按
//!    ISAAC-64 解密；
//! 3. **诚实失效标注**：当本地无缓存且云端拉取/解密均失败时，明确返回状态
//!    `本地未缓存且原链接已失效`。

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aes::cipher::{BlockModeDecrypt, KeyInit};
use anyhow::{anyhow, bail, Result};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};

use crate::contract::SnsMedia;
use crate::decrypt::{self, detect_image_extension, parse_aes_key};
use crate::error::AppResult;
use crate::image::{ending, unwrap_wxgf, ImageFormat};
use crate::image_keys::{acquire_image_keys, DEFAULT_SCAN_BUDGET};
use crate::isaac64;
use crate::sns::is_wechat_media_url;

type Aes128EcbDec = ecb::Decryptor<aes::Aes128>;

/// 本地 `Sns/Img/` 缓存索引 `mt` 的固定查找优先级：高清原图（2）→ 大图（6）→ 缩略图（1）。
pub const SNS_CACHE_MT_ORDER: [u8; 3] = [2, 6, 1];

/// 本地未缓存且云端不可用时的统一诚实提示文案。
pub const SNS_MEDIA_UNAVAILABLE_LABEL: &str = "本地未缓存且原链接已失效";

/// V2 缓存文件 4 字节前缀标识（`\x07\x08V2`）。
const V2_PREFIX_4: [u8; 4] = [0x07, 0x08, b'V', b'2'];

/// 当前账号纯硬盘动态推导出的图片解密密钥对（自定义 [`fmt::Debug`] 隐藏密钥字节）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DynamicImageKeys {
    /// 尾段单字节 XOR 密钥。
    pub xor_key: u8,
    /// 动态推导出的 16 字节 AES-128-ECB 密钥。
    pub aes_key: [u8; 16],
    /// 是否通过了账号缩略图完整 JPEG + XOR 尾校验。
    pub verified: bool,
}

impl fmt::Debug for DynamicImageKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicImageKeys")
            .field("verified", &self.verified)
            .finish_non_exhaustive()
    }
}

/// 纯硬盘动态推导当前账号的图片解密密钥（`kvcomm` 文件名 + 账号本地 `_t.dat` 样本校验）。
///
/// # Errors
///
/// 无法读取 `kvcomm` 目录、找不到样本缩略图或无唯一匹配密钥时返回 [`crate::AppError`]。
pub fn derive_account_image_keys(
    kvcomm_dirs: &[PathBuf],
    account_dir: &Path,
    wxid: Option<&str>,
    scan_budget: Option<usize>,
) -> AppResult<DynamicImageKeys> {
    let budget = scan_budget.unwrap_or(DEFAULT_SCAN_BUDGET);
    let keys = acquire_image_keys(kvcomm_dirs, account_dir, wxid, budget)?;
    let xor_key = keys.image_xor_key.ok_or_else(|| {
        crate::AppError::new(
            "image_key_missing_xor",
            "Derived image keys did not include an XOR key",
            4,
        )
    })?;
    let aes_text = keys.image_aes_key.as_deref().ok_or_else(|| {
        crate::AppError::new(
            "image_key_missing_aes",
            "Derived image keys did not include an AES key",
            4,
        )
    })?;
    let aes_key = parse_aes_key(aes_text).ok_or_else(|| {
        crate::AppError::new(
            "image_key_invalid_aes",
            "Derived AES image key could not be parsed into 16 bytes",
            4,
        )
    })?;
    Ok(DynamicImageKeys {
        xor_key,
        aes_key,
        verified: keys.verified,
    })
}

/// 计算朋友圈本地缓存索引键：`md5("{tl_id}_{media_id}_{mt}")`（32 位小写十六进制）。
#[must_use]
pub fn sns_cache_key_md5(tl_id: &str, media_id: &str, mt: u8) -> String {
    let raw = format!("{}_{}_{}", tl_id.trim(), media_id.trim(), mt);
    let digest = Md5::digest(raw.as_bytes());
    let mut out = String::with_capacity(32);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// 按 `mt = 2, 6, 1` 顺序生成全部候选本地缓存索引键。
#[must_use]
pub fn candidate_sns_cache_keys(tl_id: &str, media_id: &str) -> [(u8, String); 3] {
    [
        (2, sns_cache_key_md5(tl_id, media_id, 2)),
        (6, sns_cache_key_md5(tl_id, media_id, 6)),
        (1, sns_cache_key_md5(tl_id, media_id, 1)),
    ]
}

/// 账号 `Sns/Img/` 缓存目录的轻量文件名索引（兼容平铺、按两字符分片、按月份子目录等布局）。
#[derive(Debug, Default)]
pub struct SnsImgCacheIndex {
    root: PathBuf,
    files: HashMap<String, PathBuf>,
}

impl SnsImgCacheIndex {
    /// 扫描 `sns_img_dir` 建立缓存索引（仅读取目录元数据，不读文件内容，有安全遍历上限）。
    #[must_use]
    pub fn build(sns_img_dir: &Path) -> Self {
        let mut files = HashMap::new();
        if sns_img_dir.is_dir() {
            for entry in walkdir::WalkDir::new(sns_img_dir)
                .max_depth(4)
                .into_iter()
                .take(100_000)
                .flatten()
            {
                if !entry.file_type().is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                let stem = name
                    .strip_suffix(".dat")
                    .or_else(|| name.strip_suffix(".jpg"))
                    .or_else(|| name.strip_suffix(".jpeg"))
                    .or_else(|| name.strip_suffix(".png"))
                    .or_else(|| name.strip_suffix(".webp"))
                    .unwrap_or(&name)
                    .to_string();
                files.entry(stem).or_insert_with(|| entry.into_path());
            }
        }
        Self {
            root: sns_img_dir.to_path_buf(),
            files,
        }
    }

    /// 按 `mt = 2, 6, 1` 顺序在 `Sns/Img/` 中查找首个存在的缓存文件。
    #[must_use]
    pub fn find_best_match(&self, tl_id: &str, media_id: &str) -> Option<(u8, String, PathBuf)> {
        if tl_id.trim().is_empty() || media_id.trim().is_empty() {
            return None;
        }
        for (mt, key) in candidate_sns_cache_keys(tl_id, media_id) {
            if let Some(found) = self.files.get(&key) {
                return Some((mt, key, found.clone()));
            }
            // 快速直查常见直接路径与 2 位前缀分片路径
            let shard = &key[..2];
            for candidate in [
                self.root.join(&key),
                self.root.join(format!("{key}.dat")),
                self.root.join(format!("{key}.jpg")),
                self.root.join(shard).join(&key),
                self.root.join(shard).join(format!("{key}.dat")),
            ] {
                if candidate.is_file() {
                    return Some((mt, key, candidate));
                }
            }
        }
        None
    }
}

/// 将 JPEG 字节安全截断至尾标 `FF D9`（先走结构化段解析，无法结构化时回退搜索末位 `FF D9`）。
///
/// 返回是否发生了截断或确认以 `FF D9` 结尾。
pub fn truncate_jpeg_to_eoi(bytes: &mut Vec<u8>) -> bool {
    if !matches!(ImageFormat::of(bytes), Some(ImageFormat::Jpeg)) {
        return false;
    }
    match ending::of(bytes) {
        ending::Ending::At(end) if end >= 4 && end <= bytes.len() => {
            bytes.truncate(end);
            return bytes.ends_with(&[0xFF, 0xD9]);
        }
        _ => {}
    }
    if let Some(pos) = bytes.windows(2).rposition(|w| w == [0xFF, 0xD9]) {
        bytes.truncate(pos + 2);
        return true;
    }
    false
}

/// 解密 `\x07\x08V2` 朋友圈本地缓存字节，并在还原为 JPEG 时截断至尾标 `FF D9`。
///
/// 兼容标准微信 4.x 15 字节头 V2（PKCS7 填充 AES-128-ECB + 明文中段 + XOR 尾段）以及
/// 无 PKCS7 填充的固定 1024 字节 AES-128-ECB 变体；对 WXGF 容器会自动解包。
///
/// # Errors
///
/// 当密钥与文件不匹配、文件损坏或还原结果不是合法图片格式时返回错误。
pub fn decrypt_sns_v2_cache(
    data: &[u8],
    xor_key: u8,
    aes_key: &[u8; 16],
) -> Result<Vec<u8>> {
    if data.len() < 4 {
        bail!("sns cache file too small");
    }

    // 非 V2 加密缓存但本身已是明文图片时直接规范化返回
    if !data.starts_with(&V2_PREFIX_4) && ImageFormat::of(data).is_some() {
        let mut out = data.to_vec();
        if matches!(ImageFormat::of(&out), Some(ImageFormat::Jpeg)) {
            let _ = truncate_jpeg_to_eoi(&mut out);
        }
        return Ok(out);
    }

    // 优先走标准 WeChat V2 `.dat`（15 字节头 + AES-128-ECB(PKCS7) + 明文中段 + XOR 尾段）
    let mut plain = match decrypt::decrypt_dat(data, xor_key, Some(aes_key)) {
        Ok(res) if res.ext != ".bin" => res.data,
        primary_result => {
            // 兼容无 PKCS7 填充的 1024 字节 AES-128-ECB 变体（仅当还原头为有效图片/WXGF 时接受）
            match decrypt_v2_unpadded_1024(data, xor_key, aes_key) {
                Ok(buf) => buf,
                Err(_) => match primary_result {
                    Ok(_) => bail!("decrypted cache payload is not a recognized image format"),
                    Err(e) => return Err(e),
                },
            }
        }
    };

    if plain.starts_with(b"wxgf") {
        let (unwrapped, failure) = unwrap_wxgf(plain);
        if let Some(reason) = failure {
            bail!("failed to unwrap wxgf sns cache: {reason:?}");
        }
        plain = unwrapped;
    }

    if matches!(ImageFormat::of(&plain), Some(ImageFormat::Jpeg)) {
        let has_eoi = truncate_jpeg_to_eoi(&mut plain);
        if !has_eoi {
            bail!("decrypted JPEG cache missing FF D9 EOI marker");
        }
    } else if ImageFormat::of(&plain).is_none() {
        bail!(
            "decrypted cache does not start with valid image header (detected ext={})",
            detect_image_extension(&plain)
        );
    }

    Ok(plain)
}

/// 兼容无 PKCS7 填充的 `\x07\x08V2` 变体（15 字节头 + 固定最多 1024 字节 AES-128-ECB + 中段 + XOR 尾段）。
fn decrypt_v2_unpadded_1024(
    data: &[u8],
    xor_key: u8,
    aes_key: &[u8; 16],
) -> Result<Vec<u8>> {
    if data.len() < 15 + 16 || !data.starts_with(&V2_PREFIX_4) {
        bail!("not an unpadded V2 cache");
    }
    let payload = &data[15..];
    let header_aes_len = i32::from_le_bytes([data[6], data[7], data[8], data[9]]);
    let header_xor_len = i32::from_le_bytes([data[10], data[11], data[12], data[13]]);
    let aes_len = usize::try_from(header_aes_len)
        .ok()
        .filter(|&n| (16..=1024).contains(&n) && n.is_multiple_of(16) && n <= payload.len())
        .unwrap_or_else(|| (payload.len().min(1024) / 16) * 16);
    if aes_len == 0 {
        bail!("invalid unpadded V2 aes length");
    }
    let mut cipher = Aes128EcbDec::new(aes_key.into());
    let mut out = Vec::with_capacity(payload.len());
    let (blocks, _) = payload[..aes_len].as_chunks::<16>();
    for chunk in blocks {
        let mut block = aes::cipher::Array::from(*chunk);
        cipher.decrypt_block(&mut block);
        out.extend_from_slice(&block);
    }
    let remaining = &payload[aes_len..];
    let xor_len = usize::try_from(header_xor_len)
        .ok()
        .filter(|&n| n <= remaining.len())
        .unwrap_or(0);
    let raw_len = remaining.len() - xor_len;
    out.extend_from_slice(&remaining[..raw_len]);
    out.extend(remaining[raw_len..].iter().map(|b| b ^ xor_key));

    if ImageFormat::of(&out).is_none() && !out.starts_with(b"wxgf") {
        bail!("unpadded V2 decryption did not yield valid image magic");
    }
    Ok(out)
}

// ───────────────────────── 第二通道：云端兜底与诚实失败标注 ─────────────────────────

/// 云端媒体拉取错误分类。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloudFetchError {
    /// 目标地址为空或不在微信媒体安全域名白名单内。
    DisallowedUrl,
    /// 服务器返回非 2xx HTTP 状态码（如 404 失效）。
    HttpStatus(u16),
    /// 网络不可达、超时或系统调用失败。
    Network(String),
}

impl fmt::Display for CloudFetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisallowedUrl => f.write_str("disallowed or empty cloud media url"),
            Self::HttpStatus(code) => write!(f, "HTTP {code}"),
            Self::Network(msg) => write!(f, "network error: {msg}"),
        }
    }
}

impl std::error::Error for CloudFetchError {}

/// 云端媒体拉取抽象（允许单测注入确定性 200/404 模拟实现，避免单测访问公网）。
pub trait CloudMediaFetcher: fmt::Debug {
    /// 下载指定 HTTPS 媒体 URL 的原始字节。
    ///
    /// # Errors
    ///
    /// 地址不在白名单、HTTP 非 200 或网络错误时返回 [`CloudFetchError`]。
    fn fetch(&self, url: &str) -> std::result::Result<Vec<u8>, CloudFetchError>;
}

/// 禁用云端请求的离线抓取器（纯离线模式使用）。
#[derive(Clone, Copy, Debug, Default)]
pub struct OfflineOnlyCloudFetcher;

impl CloudMediaFetcher for OfflineOnlyCloudFetcher {
    fn fetch(&self, _url: &str) -> std::result::Result<Vec<u8>, CloudFetchError> {
        Err(CloudFetchError::Network("offline mode enabled".into()))
    }
}

/// 基于系统内置 `curl` 的零额外依赖云端兜底抓取器（强制微信媒体 HTTPS 域名白名单 + 10 秒超时 + 25 MiB 上限）。
#[derive(Clone, Copy, Debug)]
pub struct SystemCurlCloudFetcher {
    /// 单次请求超时（秒）。
    pub timeout_secs: u64,
    /// 最大允许响应体大小（字节）。
    pub max_bytes: u64,
}

impl Default for SystemCurlCloudFetcher {
    fn default() -> Self {
        Self {
            timeout_secs: 10,
            max_bytes: 25 * 1024 * 1024,
        }
    }
}

impl CloudMediaFetcher for SystemCurlCloudFetcher {
    fn fetch(&self, url: &str) -> std::result::Result<Vec<u8>, CloudFetchError> {
        if !is_wechat_media_url(url) {
            return Err(CloudFetchError::DisallowedUrl);
        }
        let curl_bin = if cfg!(windows) {
            "curl.exe"
        } else {
            "/usr/bin/curl"
        };
        let timeout_arg = self.timeout_secs.max(1).to_string();
        let max_bytes_arg = self.max_bytes.max(1024).to_string();
        let mut cmd = Command::new(curl_bin);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let output = cmd
            .args([
                "--silent",
                "--show-error",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-redirs",
                "3",
                "--max-time",
                &timeout_arg,
                "--max-filesize",
                &max_bytes_arg,
                "--write-out",
                "\n%{http_code}",
                "--",
                url,
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| CloudFetchError::Network(e.to_string()))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(CloudFetchError::Network(stderr));
        }

        let Some(split_at) = output.stdout.iter().rposition(|&b| b == b'\n') else {
            return Err(CloudFetchError::Network("missing http status trailer".into()));
        };
        let body = &output.stdout[..split_at];
        let code_text = String::from_utf8_lossy(&output.stdout[split_at + 1..]);
        let status_code = code_text
            .trim()
            .parse::<u16>()
            .map_err(|_| CloudFetchError::Network("invalid http status trailer".into()))?;
        if !(200..300).contains(&status_code) {
            return Err(CloudFetchError::HttpStatus(status_code));
        }
        Ok(body.to_vec())
    }
}

/// 解密云端朋友圈媒体字节（必要时按 `enc_key` 执行 ISAAC-64 异或解密、解包 WXGF 并截断 JPEG 尾标）。
///
/// # Errors
///
/// 响应体为空或解密后仍不是合法图片时返回错误。
pub fn decrypt_sns_cloud_bytes(mut raw: Vec<u8>, enc_key: Option<&str>) -> Result<Vec<u8>> {
    if raw.len() < 4 {
        bail!("cloud media payload too small");
    }
    if ImageFormat::of(&raw).is_none() && !raw.starts_with(b"wxgf") {
        if let Some(key) = enc_key.map(str::trim).filter(|k| !k.is_empty()) {
            isaac64::xor_in_place(&mut raw, key, None);
        }
    }
    if raw.starts_with(b"wxgf") {
        let (unwrapped, failure) = unwrap_wxgf(raw);
        if let Some(reason) = failure {
            bail!("failed to unwrap cloud wxgf payload: {reason:?}");
        }
        raw = unwrapped;
    }
    if matches!(ImageFormat::of(&raw), Some(ImageFormat::Jpeg)) {
        let has_eoi = truncate_jpeg_to_eoi(&mut raw);
        if !has_eoi {
            return Err(anyhow!("cloud JPEG payload missing FF D9 EOI marker"));
        }
    } else if ImageFormat::of(&raw).is_none() {
        bail!("cloud payload is not a valid image after decryption");
    }
    Ok(raw)
}

/// 朋友圈媒体解析通道来源。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SnsMediaSource {
    /// 第一通道：命中账号 `Sns/Img/` 离线本地缓存原图。
    LocalCache {
        /// 命中的缓存清晰度档位（按 `2, 6, 1` 顺序优先）。
        mt: u8,
        /// 命中的 MD5 索引键。
        cache_key: String,
    },
    /// 第二通道：本地无缓存，通过云端链接解密兜底还原。
    CloudFallback,
    /// 双通道均不可用（本地未缓存且云端失效）。
    Unavailable,
}

/// 单张朋友圈媒体的双通道解析结果。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedSnsMedia {
    /// 解析通道来源。
    pub source: SnsMediaSource,
    /// 是否成功还原出可用图片。
    pub available: bool,
    /// 面向用户的清晰中文状态标签（失效时恒为 `"本地未缓存且原链接已失效"`）。
    pub status_label: String,
    /// 还原后的图片 MIME 类型（如 `image/jpeg`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// 还原后的图片字节长度。
    pub bytes_len: usize,
    /// 还原后的图片原始字节（序列化给前端预览摘要时可跳过）。
    #[serde(skip)]
    pub data: Option<Vec<u8>>,
    /// 脱敏后的诊断说明（仅含状态码/通道信息，不含本地用户路径）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

impl fmt::Debug for ResolvedSnsMedia {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedSnsMedia")
            .field("source", &self.source)
            .field("available", &self.available)
            .field("status_label", &self.status_label)
            .field("mime", &self.mime)
            .field("bytes_len", &self.bytes_len)
            .field("diagnostic", &self.diagnostic)
            .finish()
    }
}

/// 按「本地 `Sns/Img/` 缓存原图优先（`mt = 2, 6, 1`）→ 云端链接兜底 → 诚实标注失效」解析朋友圈单图。
#[must_use]
pub fn resolve_sns_media_dual_channel(
    tl_id: &str,
    media: &SnsMedia,
    cache_index: Option<&SnsImgCacheIndex>,
    image_keys: Option<&DynamicImageKeys>,
    cloud_fetcher: &dyn CloudMediaFetcher,
) -> ResolvedSnsMedia {
    let mut local_reason = "local_cache_not_configured".to_string();

    // 第一通道：离线本地缓存优先
    if let (Some(index), Some(media_id)) = (cache_index, media.id.as_deref()) {
        if let Some((mt, cache_key, path)) = index.find_best_match(tl_id, media_id) {
            match std::fs::read(&path) {
                Ok(raw) => {
                    let decrypted = if raw.starts_with(&V2_PREFIX_4) {
                        match image_keys {
                            Some(keys) => decrypt_sns_v2_cache(&raw, keys.xor_key, &keys.aes_key),
                            None => Err(anyhow!("missing derived account image keys for V2 cache")),
                        }
                    } else {
                        let xor = image_keys.map_or(0, |k| k.xor_key);
                        let aes = image_keys.map_or([0u8; 16], |k| k.aes_key);
                        decrypt_sns_v2_cache(&raw, xor, &aes)
                    };

                    match decrypted {
                        Ok(bytes) => {
                            let mime = ImageFormat::of(&bytes)
                                .map(|f| f.mime().to_string())
                                .unwrap_or_else(|| "image/jpeg".into());
                            let bytes_len = bytes.len();
                            return ResolvedSnsMedia {
                                source: SnsMediaSource::LocalCache { mt, cache_key },
                                available: true,
                                status_label: format!("本地缓存原图（mt={mt}）"),
                                mime: Some(mime),
                                bytes_len,
                                data: Some(bytes),
                                diagnostic: None,
                            };
                        }
                        Err(err) => {
                            local_reason = format!("local_cache_decrypt_failed: {err}");
                        }
                    }
                }
                Err(err) => {
                    local_reason = format!("local_cache_read_failed: {}", err.kind());
                }
            }
        } else {
            local_reason = "local_cache_miss".into();
        }
    } else if cache_index.is_some() {
        local_reason = "missing_media_id".into();
    }

    // 第二通道：云端链接兜底
    let cloud_url = media.url.trim();
    if !cloud_url.is_empty() {
        match cloud_fetcher.fetch(cloud_url) {
            Ok(raw) => match decrypt_sns_cloud_bytes(raw, media.key.as_deref()) {
                Ok(bytes) => {
                    let mime = ImageFormat::of(&bytes)
                        .map(|f| f.mime().to_string())
                        .unwrap_or_else(|| "image/jpeg".into());
                    let bytes_len = bytes.len();
                    return ResolvedSnsMedia {
                        source: SnsMediaSource::CloudFallback,
                        available: true,
                        status_label: "云端兜底原图".into(),
                        mime: Some(mime),
                        bytes_len,
                        data: Some(bytes),
                        diagnostic: Some(local_reason),
                    };
                }
                Err(err) => {
                    return ResolvedSnsMedia {
                        source: SnsMediaSource::Unavailable,
                        available: false,
                        status_label: SNS_MEDIA_UNAVAILABLE_LABEL.into(),
                        mime: None,
                        bytes_len: 0,
                        data: None,
                        diagnostic: Some(format!("{local_reason}; cloud_decrypt_failed: {err}")),
                    };
                }
            },
            Err(err) => {
                return ResolvedSnsMedia {
                    source: SnsMediaSource::Unavailable,
                    available: false,
                    status_label: SNS_MEDIA_UNAVAILABLE_LABEL.into(),
                    mime: None,
                    bytes_len: 0,
                    data: None,
                    diagnostic: Some(format!("{local_reason}; cloud_fetch_failed: {err}")),
                };
            }
        }
    }

    ResolvedSnsMedia {
        source: SnsMediaSource::Unavailable,
        available: false,
        status_label: SNS_MEDIA_UNAVAILABLE_LABEL.into(),
        mime: None,
        bytes_len: 0,
        data: None,
        diagnostic: Some(format!("{local_reason}; cloud_url_empty")),
    }
}

#[cfg(test)]
#[expect(
    clippy::cast_possible_truncation,
    reason = "测试夹具构造和断言使用确定性样本"
)]
mod tests {
    use super::*;
    use aes::cipher::{BlockModeEncrypt, KeyInit};
    use xpa_native::fixture::TestDir;

    const V2_MAGIC: [u8; 6] = [0x07, 0x08, 0x56, 0x32, 0x08, 0x07];

    fn make_valid_jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut out = Vec::new();
        let mut pixels = Vec::with_capacity(usize::from(width) * usize::from(height) * 3);
        for y in 0..usize::from(height) {
            for x in 0..usize::from(width) {
                let r = ((x * 37 + y * 17) ^ (x * y)) as u8;
                let g = ((x * 13 + y * 53) ^ (x + y * 7)) as u8;
                let b = ((x * 29 + y * 41) ^ ((x ^ y) * 3)) as u8;
                pixels.extend_from_slice(&[r, g, b]);
            }
        }
        jpeg_encoder::Encoder::new(&mut out, 90)
            .encode(&pixels, width, height, jpeg_encoder::ColorType::Rgb)
            .unwrap();
        assert!(out.starts_with(&[0xFF, 0xD8, 0xFF]));
        assert!(out.ends_with(&[0xFF, 0xD9]));
        out
    }

    fn encrypt_v2_dat(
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
        let mut out = V2_MAGIC.to_vec();
        out.extend_from_slice(&i32::try_from(aes_len).unwrap().to_le_bytes());
        out.extend_from_slice(&i32::try_from(xor_len).unwrap().to_le_bytes());
        out.push(0x01);
        out.extend(cipher);
        out.extend_from_slice(raw_part);
        out.extend(xor_part.iter().map(|b| b ^ xor_key));
        out
    }

    #[derive(Debug)]
    struct MockCloudFetcher {
        response: std::result::Result<Vec<u8>, CloudFetchError>,
        called: std::sync::atomic::AtomicUsize,
    }

    impl CloudMediaFetcher for MockCloudFetcher {
        fn fetch(&self, _url: &str) -> std::result::Result<Vec<u8>, CloudFetchError> {
            self.called
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.response.clone()
        }
    }

    fn sample_media(id: &str, url: &str, key: Option<&str>) -> SnsMedia {
        SnsMedia {
            id: Some(id.into()),
            url: url.into(),
            thumb: String::new(),
            md5: None,
            token: None,
            key: key.map(String::from),
            enc_idx: None,
            raw_url: None,
            raw_thumb: None,
            resolved_url: None,
            resolved_thumb_url: None,
            proxy_url: None,
            proxy_thumb_url: None,
            live_photo: None,
        }
    }

    #[test]
    fn derives_dynamic_account_image_keys_and_decrypts_v2_cache_with_ff_d9_truncation() {
        let dir = TestDir::new("xpa-sns-v2-e2e");
        let kvcomm_dir = dir.join("app_data").join("net").join("kvcomm");
        let account_dir = dir.join("wxid_test_0001");
        let sns_img_dir = account_dir.join("Sns").join("Img");
        std::fs::create_dir_all(&kvcomm_dir).unwrap();
        std::fs::create_dir_all(&sns_img_dir).unwrap();

        // 1. 构造纯硬盘 kvcomm 文件与账号动态推导密钥（零硬编码密钥）
        let code: u64 = 123_456_789;
        std::fs::write(kvcomm_dir.join(format!("key_{code}_1.statistic")), b"").unwrap();
        let (expected_xor, expected_aes_str) =
            crate::keys::derive_image_keys(code, "wxid_test_0001");
        let expected_aes = parse_aes_key(&expected_aes_str).unwrap();

        // 写入账号缩略图样本供 derive_account_image_keys 验证
        let thumb_jpeg = make_valid_jpeg(64, 64);
        let thumb_aes_len = (thumb_jpeg.len() - 16).min(1024);
        let thumb_v2 = encrypt_v2_dat(&thumb_jpeg, thumb_aes_len, 16, &expected_aes, expected_xor);
        std::fs::write(account_dir.join("sample_t.dat"), &thumb_v2).unwrap();

        let derived = derive_account_image_keys(
            &[kvcomm_dir],
            &account_dir,
            Some("wxid_test_0001"),
            Some(1000),
        )
        .unwrap();
        assert!(derived.verified);
        assert_eq!(derived.xor_key, expected_xor);
        assert_eq!(derived.aes_key, expected_aes);

        // 2. 构造带尾随垃圾字节（位于 FF D9 之后）的高清 V2 缓存，写入 mt=6 与 mt=2，验证优先取 mt=2 且截断至 FF D9
        let hd_jpeg = make_valid_jpeg(160, 120);
        assert!(hd_jpeg.len() > 1400, "hd jpeg should exceed 1024 bytes");
        let mut padded_hd = hd_jpeg.clone();
        padded_hd.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x11, 0x22, 0x33]);

        let cache_v2_mt2 = encrypt_v2_dat(&padded_hd, 1024, 128, &derived.aes_key, derived.xor_key);
        let cache_v2_mt6 = encrypt_v2_dat(&thumb_jpeg, thumb_aes_len, 16, &derived.aes_key, derived.xor_key);

        let tl_id = "14000000000000000099";
        let media_id = "9001";
        let key_mt2 = sns_cache_key_md5(tl_id, media_id, 2);
        let key_mt6 = sns_cache_key_md5(tl_id, media_id, 6);
        std::fs::write(sns_img_dir.join(&key_mt6), &cache_v2_mt6).unwrap();
        std::fs::write(sns_img_dir.join(&key_mt2), &cache_v2_mt2).unwrap();

        let index = SnsImgCacheIndex::build(&sns_img_dir);
        let cloud = MockCloudFetcher {
            response: Err(CloudFetchError::HttpStatus(404)),
            called: std::sync::atomic::AtomicUsize::new(0),
        };
        let media = sample_media(media_id, "https://mmsns.qpic.cn/mmsns/demo/0", Some("2105122989"));
        let resolved = resolve_sns_media_dual_channel(tl_id, &media, Some(&index), Some(&derived), &cloud);

        assert!(resolved.available);
        assert_eq!(
            resolved.source,
            SnsMediaSource::LocalCache {
                mt: 2,
                cache_key: key_mt2,
            }
        );
        assert_eq!(cloud.called.load(std::sync::atomic::Ordering::SeqCst), 0, "local hit must not hit cloud");
        let got_bytes = resolved.data.unwrap();
        assert_eq!(got_bytes, hd_jpeg, "trailing garbage after FF D9 must be truncated");
        assert!(got_bytes.ends_with(&[0xFF, 0xD9]));
    }

    #[test]
    fn falls_back_to_mt_6_then_1_and_cloud_isaac64_and_marks_404_honestly() {
        let dir = TestDir::new("xpa-sns-fallback");
        let sns_img_dir = dir.join("Sns").join("Img");
        std::fs::create_dir_all(&sns_img_dir).unwrap();

        let (_, aes_str) = crate::keys::derive_image_keys(98765, "wxid_demo_0001");
        let keys = DynamicImageKeys {
            xor_key: 0x35,
            aes_key: parse_aes_key(&aes_str).unwrap(),
            verified: true,
        };

        // 1. 仅存在 mt=1 缓存时按 2 -> 6 -> 1 命中 mt=1
        let jpg = make_valid_jpeg(64, 64);
        let key_mt1 = sns_cache_key_md5("tl_1", "m_1", 1);
        let encrypted_mt1 = encrypt_v2_dat(
            &jpg,
            (jpg.len() - 16).min(1024),
            16,
            &keys.aes_key,
            keys.xor_key,
        );
        std::fs::write(sns_img_dir.join("2026-11").join(&key_mt1), &encrypted_mt1)
            .or_else(|_| {
                std::fs::create_dir_all(sns_img_dir.join("2026-11")).unwrap();
                std::fs::write(sns_img_dir.join("2026-11").join(&key_mt1), &encrypted_mt1)
            })
            .unwrap();
        let index = SnsImgCacheIndex::build(&sns_img_dir);
        let cloud_404 = MockCloudFetcher {
            response: Err(CloudFetchError::HttpStatus(404)),
            called: std::sync::atomic::AtomicUsize::new(0),
        };
        let res_mt1 = resolve_sns_media_dual_channel(
            "tl_1",
            &sample_media("m_1", "https://mmsns.qpic.cn/mmsns/demo/0", Some("2105122989")),
            Some(&index),
            Some(&keys),
            &cloud_404,
        );
        assert!(res_mt1.available);
        assert_eq!(
            res_mt1.source,
            SnsMediaSource::LocalCache {
                mt: 1,
                cache_key: key_mt1,
            }
        );

        // 2. 本地无缓存 + 云端 200（ISAAC-64 加密）走第二通道兜底还原
        let mut cloud_enc = jpg.clone();
        cloud_enc.extend_from_slice(&[0xDE, 0xAD]); // 测试云端同样截断至 FF D9
        isaac64::xor_in_place(&mut cloud_enc, "2105122989", None);
        let cloud_ok = MockCloudFetcher {
            response: Ok(cloud_enc),
            called: std::sync::atomic::AtomicUsize::new(0),
        };
        let res_cloud = resolve_sns_media_dual_channel(
            "tl_miss",
            &sample_media("m_cloud", "https://mmsns.qpic.cn/mmsns/demo/0", Some("2105122989")),
            Some(&index),
            Some(&keys),
            &cloud_ok,
        );
        assert!(res_cloud.available);
        assert_eq!(res_cloud.source, SnsMediaSource::CloudFallback);
        assert_eq!(res_cloud.data.unwrap(), jpg);

        // 3. 本地无缓存且云端 404 → 诚实标注「本地未缓存且原链接已失效」
        let res_unavailable = resolve_sns_media_dual_channel(
            "tl_miss",
            &sample_media("m_gone", "https://mmsns.qpic.cn/mmsns/gone/0", Some("2105122989")),
            Some(&index),
            Some(&keys),
            &cloud_404,
        );
        assert!(!res_unavailable.available);
        assert_eq!(res_unavailable.source, SnsMediaSource::Unavailable);
        assert_eq!(res_unavailable.status_label, SNS_MEDIA_UNAVAILABLE_LABEL);
        assert!(res_unavailable
            .diagnostic
            .as_deref()
            .is_some_and(|d| d.contains("HTTP 404")));
    }
}
