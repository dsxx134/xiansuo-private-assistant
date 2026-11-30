//! 朋友圈与消息解析使用的核心数据结构契约。

use serde::{Deserialize, Serialize};

/// 在朋友圈发过动态的人，最近发的在前。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnsUsers {
    /// 发布者的 wxid。
    pub usernames: Vec<String>,
}

/// 朋友圈动态统计。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnsStats {
    /// 本机保存的动态数。
    pub total_posts: i64,
    /// 发了这些动态的人数。
    pub total_friends: i64,
    /// 其中账号自己的动态数；不知道账号的 wxid 时为 `null`。
    pub my_posts: Option<i64>,
}

/// 单个联系人的朋友圈动态计数。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserPosts {
    /// 这个人的 wxid。
    pub username: String,
    /// 本机保存的这个人的动态数。
    pub total_posts: i64,
}

/// 朋友圈动态的一页，从新到旧。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnsTimeline {
    /// 这一页的动态。
    pub timeline: Vec<SnsPost>,
}

/// 一条朋友圈动态。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnsPost {
    /// 微信给动态的 ID；XML 中没有时为 `tid`。
    pub id: String,
    /// 这一行在微信的表中的 ID，写成十进制。
    pub tid: String,
    /// 发布者的 wxid。
    pub username: String,
    /// 发布者在账号中的显示名：备注，没有时依次用昵称、微信号和用户名本身。
    pub nickname: String,
    /// 发布的时间；动态中没有写时为 0。
    pub create_time: i64,
    /// 动态的文字。
    pub content_desc: String,
    /// 微信的动态类型：1 为图片，15 为视频，其他为链接等；XML 中没有时为 1。
    #[serde(rename = "type")]
    pub kind: i64,
    /// 微信保存的动态 XML。
    pub raw_xml: String,
    /// 动态中的图片或视频。
    pub media: Vec<SnsMedia>,
    /// 点赞者的昵称。
    pub likes: Vec<String>,
    /// 评论，按动态 XML 中的顺序。
    pub comments: Vec<SnsComment>,
    /// 动态视频的密钥（`<enc key>`），也能解开视频的封面。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_key: Option<String>,
    /// 发布者头像的地址；没有时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    /// 发布的地点；动态中没有写时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<SnsLocation>,
}

/// 动态中的一张图片或一段视频。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnsMedia {
    /// 媒体在微信动态 XML 中的 `<id>`（用于 `Sns/Img/` 缓存索引 `md5("{tl_id}_{media_id}_{mt}")`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// 完整的图片或视频地址。
    pub url: String,
    /// 缩略图地址。
    pub thumb: String,
    /// 动态中写的文件 MD5。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    /// 微信服务器要求的访问令牌。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// 解密文件的密钥。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// 动态给文件写的 `enc_idx` 属性。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enc_idx: Option<String>,
    /// 原始媒体地址。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_url: Option<String>,
    /// 原始缩略图地址。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_thumb: Option<String>,
    /// 本地解析或数据 URL 结果。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_url: Option<String>,
    /// 本地解析或数据 URL 缩略图结果。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_thumb_url: Option<String>,
    /// 代理地址（预留字段）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    /// 缩略图代理地址（预留字段）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_thumb_url: Option<String>,
    /// 实况照片中动的部分。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_photo: Option<SnsLivePhoto>,
}

/// 实况照片中的视频。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnsLivePhoto {
    /// 视频地址。
    pub url: String,
    /// 视频的缩略图地址。
    pub thumb: String,
    /// 微信服务器要求的访问令牌。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// 解密视频的密钥。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// 动态中写的视频 MD5。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    /// 动态给视频写的 `enc_idx` 属性。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enc_idx: Option<String>,
    /// 原始视频地址。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_url: Option<String>,
    /// 原始缩略图地址。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_thumb: Option<String>,
    /// 解析后的视频地址。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_url: Option<String>,
    /// 解析后的缩略图地址。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_thumb_url: Option<String>,
    /// 代理地址（预留字段）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    /// 缩略图代理地址（预留字段）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_thumb_url: Option<String>,
}

/// 动态下的一条评论。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnsComment {
    /// 微信给评论的 ID；动态中没有时为生成的 `cmt_…`。
    pub id: String,
    /// 评论者的昵称。
    pub nickname: String,
    /// 评论者的 wxid；动态中没有写时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// 评论的文字；只有表情的评论为空。
    pub content: String,
    /// 所回复的评论；没有时为空。
    pub ref_comment_id: String,
    /// 所回复的人的 wxid；不是回复，或动态中没有写时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_username: Option<String>,
    /// 所回复的人的昵称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_nickname: Option<String>,
    /// 评论中的表情；没有时省略。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emojis: Vec<SnsEmoji>,
}

/// 评论中的一个表情。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnsEmoji {
    /// 不加密的地址；只有 `encryptUrl` 时为空。
    pub url: String,
    /// 表情的 MD5；评论中没有写时为空。
    pub md5: String,
    /// 宽度，单位为像素；评论中没有写时为 `null`。
    pub width: Option<i64>,
    /// 高度，单位为像素；评论中没有写时为 `null`。
    pub height: Option<i64>,
    /// 加密文件的地址；没有时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypt_url: Option<String>,
    /// `encryptUrl` 的 AES 密钥；没有时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aes_key: Option<String>,
}

/// 发布动态的地点。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnsLocation {
    /// 纬度，单位为度。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latitude: Option<serde_json::Number>,
    /// 经度，单位为度。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub longitude: Option<serde_json::Number>,
    /// 城市。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// 国家。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// 地点的名称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poi_name: Option<String>,
    /// 地点的地址。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poi_address: Option<String>,
    /// 地址的名称（`poiAddressName`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poi_address_name: Option<String>,
    /// 动态为这个地点显示的标签。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// 消息只读视图（用于导出与结构化消息查询）。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageView {
    /// 本地 ID，只在所在分片中唯一。
    pub local_id: i64,
    /// 服务器 ID 的十进制字符串；消息没有服务器 ID 时为 `"0"`。
    pub server_id: String,
    /// 发送时间。
    pub create_time: i64,
    /// 消息类型。
    pub local_type: i64,
    /// 账号所有者发的为 1，否则为 0。
    pub is_send: i64,
    /// 发送者。
    pub sender_username: String,
    /// 微信保存的消息内容。
    pub content: String,
    /// 消息的文字；没有文字时为 `null`。
    pub text: Option<String>,
    /// 图片的 MD5。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_md5: Option<String>,
    /// 图片的 `.dat` 文件名。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_dat_name: Option<String>,
    /// 视频的 MD5。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_md5: Option<String>,
    /// 表情的 MD5。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub emoji_md5: Option<String>,
    /// 表情在微信服务器上的地址。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub emoji_cdn_url: Option<String>,
    /// app 消息的 `<type>`。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xml_type: Option<String>,
    /// 文件名。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// 文件扩展名，不带点。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_ext: Option<String>,
    /// 文件 MD5。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_md5: Option<String>,
    /// 文件大小，单位字节。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size: Option<i64>,
    /// 位置纬度。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location_lat: Option<f64>,
    /// 位置经度。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location_lng: Option<f64>,
    /// 位置地点名称。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location_poiname: Option<String>,
    /// 位置地址标签。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location_label: Option<String>,
    /// app 消息的种类。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_msg_kind: Option<String>,
}

impl MessageView {
    /// 将导出消息结构转换为只读查询视图。
    #[must_use]
    pub fn of(m: &crate::message::ExportMsg, my_wxid: &str) -> Self {
        let text = crate::message::parse_message_content(
            &m.content,
            m.local_type,
            Some(my_wxid),
            Some(&m.sender_username),
            m.emoji_caption.as_deref(),
        );
        let app_msg_kind =
            crate::message::appmsg::app_message_kind(&m.content, m.local_type).map(String::from);
        Self {
            local_id: m.local_id,
            server_id: m
                .server_id_raw
                .clone()
                .unwrap_or_else(|| m.server_id.to_string()),
            create_time: m.create_time,
            local_type: m.local_type,
            is_send: i64::from(m.is_send),
            sender_username: m.sender_username.clone(),
            content: m.content.clone(),
            text,
            image_md5: m.image_md5.clone(),
            image_dat_name: m.image_dat_name.clone(),
            video_md5: m.video_md5.clone(),
            emoji_md5: m.emoji_md5.clone(),
            emoji_cdn_url: m.emoji_cdn_url.clone(),
            xml_type: m.xml_type.clone(),
            file_name: m.file_name.clone(),
            file_ext: m.file_ext.clone(),
            file_md5: m.file_md5.clone(),
            file_size: m.file_size,
            location_lat: m.location_lat,
            location_lng: m.location_lng,
            location_poiname: m.location_poiname.clone(),
            location_label: m.location_label.clone(),
            app_msg_kind,
        }
    }
}

/// 从纯硬盘 `kvcomm` 缓存推导并用账号缩略图校验过的图片密钥。
#[derive(Clone, Debug, Serialize)]
pub struct ImageKeys {
    /// XOR 密钥。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_xor_key: Option<u8>,
    /// AES 密钥，16 个十六进制字符。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_aes_key: Option<String>,
    /// 两个密钥是否均通过完整校验。
    pub verified: bool,
    /// XOR 密钥是否通过完整 JPEG 解码校验。
    pub xor_verified: bool,
    /// 校验方式：`jpeg_decode_and_xor_tail` 或 `aes_header_only`。
    pub verification: String,
    /// 推导出密钥的 `kvcomm` 来源文件。
    pub sources: Vec<crate::image_keys::CandidateSource>,
    /// 读取 `kvcomm` 文件夹的诊断信息。
    pub collection: serde_json::Value,
    /// 扫描账号缩略图的诊断信息。
    pub scan: serde_json::Value,
    /// 已保存的配置键列表。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub saved: Vec<String>,
}
