# 线索 AI 私域助手（v0.1）架构与工程规格

## 1. 产品目标与核心原则

- **目标用户**：希望把个人微信历史朋友圈与单聊资产整理给 WorkBuddy 使用的非技术用户。
- **核心原则**：
  1. **100% 本地离线只读**：按页内存解密读取微信本地数据库，不修改微信目录，不落盘明文数据库，零云端上传。
  2. **零常驻进程注入**：物理删除所有微信进程挂钩/自动下载原图注入模块，图片全部通过纯硬盘文件与本地缓存还原（朋友圈保留云端 URL 仅作本地无缓存时的可选兜底）。
  3. **协议洁净透明**：项目以 MIT 开源，不加商业加密壳，依赖许可由自动化门禁严格把关。

## 2. 技术选型与仓库规划

```text
xiansuo-private-assistant/
├── crates/
│   ├── xpa-native/          # 裁剪自 WeFlow weflow-native（Unlicense + MIT windows_db_key）
│   │                        # 物理剔除 macos_key_helper 与 linux_key_helper
│   └── xpa-core/            # 只读查询、朋友圈本地缓存 V2 解密、已删去重、WorkBuddy 资产包导出
│                            # 物理剔除 image_download（hook.rs / shellcode.rs）
├── src-tauri/               # Tauri 2 桌面宿主（封装 Rust 核心为类型化 IPC 命令）
├── src/                     # React 19 + TypeScript + Tailwind CSS 4 + Radix UI（100% 洁净自研）
├── scripts/
│   └── check-compliance.mjs # 许可白名单（cargo metadata）+ 禁用路径/符号自动扫描门禁
├── docs/
│   └── architecture.md
├── sources.lock.json
├── THIRD_PARTY_NOTICES.md
└── LICENSE
```

> 注：切片 1 实现时，Rust workspace member 命名可采用 `xpa-native` / `xpa-core` 或保留精简后的内部 crate 名（需与 Tauri `src-tauri` 清晰分层），关键是满足全部物理剔除与合规门禁要求。

## 3. 上游底座裁剪规则（基于 `WeFlow@a52d4a14e513f94135ca6fa7f89b70192cd4f2c4`）

### 3.1 允许复用
- `weflow-native`：`cipher_vfs.rs`、`sqlcipher.rs`、`db.rs`、`msg.rs`、`contact.rs`、`sns.rs`、`media.rs`、`windows_db_key/`（保留 `windows_db_key/LICENSE` 的 MIT 版权声明）。
- `weflow-core`：只读聊天/联系人/朋友圈解析、`image_keys.rs` / `keys.rs`（纯硬盘 `kvcomm` 推导图片密钥）、图片解码与基础导出工具。
- 涉及 `[patch.crates-io]` 中的 `heic-rs`、`sha2` 需在切片 1 中逐一核验其开源协议均为宽松许可后方可纳入。

### 3.2 强制物理删除（零残留）
1. `crates/weflow-native/src/macos_key_helper/`（CC BY-NC-SA 4.0）
2. `crates/weflow-native/src/linux_key_helper/`（CC BY-NC-SA 4.0）
3. `crates/weflow-core/src/image_download/`（含 `hook.rs`、`shellcode.rs` 进程注入代码）
4. `crates/weflow-silk/`（v0.1 暂不打包，避免不必要的 dev/runtime 耦合，需同步解耦 `weflow-native` 对 `weflow-silk` 的测试依赖）

## 4. 平台安全防线设计

### 4.1 Windows 端：微信 4.x 安全版本门禁与 4 道降风控护栏
1. **红/黄/绿三色版本检定**：接触微信前先纯读磁盘上微信安装目录版本信息。
   - **绿灯**：实机验证通过的 4.x 版本区间，允许执行一次取钥。
   - **黄灯**：未实测过的 4.x 新版本，强制弹窗说明风险并由用户显式勾选确认后方可继续。
   - **红灯**：3.x 老版本或已知高风控版本，直接拦截并给出清晰指引。
2. **零常驻代码注入**：全程不向微信注入任何常驻 Hook 或 shellcode。
3. **图片零接触微信**：聊天图片与朋友圈本地原图全部纯读磁盘文件推导密钥与解密。
4. **一次取钥、后续彻底断开**：首次连接成功捕获 64 位数据库密钥后，通过系统凭据库（Windows Credential Manager）加密持久化；后续查看、筛选和导出即使微信彻底退出也能离线运行。

### 4.2 macOS 端：零门槛权限向导 + 朋友圈双通道原图 + 密钥导入
1. **3 步「完全磁盘访问权限」图形向导**：
   - **自动体检**：通过独立 5 秒超时探测线程/子进程检查 `~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files` 可读性，防止沙箱挂死阻塞界面。
   - **一键直达**：点击按钮打开系统设置「完全磁盘访问权限」页，配图文说明。
   - **自动亮绿灯**：后台定时轮询复检，授权后自动放行，无需手动重启或敲命令。
2. **朋友圈本地原图优先 + 云端兜底双通道**：
   - **第一通道（离线本地缓存）**：在账号 `Sns/Img/` 缓存目录下按索引键 `md5("{tl_id}_{media_id}_{mt}")` 依次尝试 `mt = 2, 6, 1`；对 `\x07\x08V2` 头缓存使用**当前账号动态推导出的 16 字节 AES-128-ECB 密钥**（绝不硬编码任何固定账号密钥）解密前 1024 字节，并对尾段做对应 XOR 解密，按 JPEG 结束标记 `FF D9` 截断还原高清原图。
   - **第二通道（云端兜底）**：本地无缓存时再尝试云端媒体 URL 解密；若均不可用，在界面与 `manifest.json` 中诚实标注「本地未缓存且原链接已失效」。
3. **已删重发残影去重**：读取 `SnsUserTimeLineBreakFlagV2` 表过滤无效/残影 `tid`，避免导出重复旧帖。
4. **多形态密钥导入（v0.1 主路径）**：支持导入单一 64 位十六进制主密钥或按库映射的 `wechat-keys.json`（含 `sns/sns.db`、`contact/contact.db`、`message/message_*.db`），加密存入 macOS Keychain 后即可全量只读同步。
5. **免关 SIP 自研取钥预研（独立非阻塞专项）**：另行在 macOS 实机验证无非商用代码、不关闭系统完整性保护（SIP）的临时取钥可行性；确认安全稳定后再合入一键向导，不阻塞 v0.1 发布。

## 5. 界面设计（100% 洁净自研，极简四栏磨砂体验）

- **左侧 4 栏导航**：
  1. `概览`：连接状态体检灯、本地只读零上传透明说明、账号与数据量摘要、快捷入口。
  2. `聊天记录`：好友/群聊检索、多选范围、单聊对话预览（带 `[我]`/`[对方]` 标记）。
  3. `朋友圈`：「我的朋友圈 / 全部朋友圈 / 指定好友」筛选、日期区间选择、**九宫格原图预览**与缺失图提示。
  4. `导出任务`：WorkBuddy 一键导出向导（支持全量导出与「每周增量」模式）、实时进度、取消与打开输出目录。
- **视觉主题**：默认提供清爽浅色与深色磨砂主题切换，所有样式、组件与图标均基于 React + Tailwind CSS 4 + Radix UI 从零自研。

## 6. WorkBuddy 一键干净资产包规范

默认推荐导出至用户选择的 WorkBuddy 工作区目录（如 `我的AI私域系统/01_原始微信资产/`，每周增量写入 `01_原始微信资产/每周增量/`），目录结构如下：

```text
<导出目录>/
├── README_使用指南.md                  # 导出摘要 + 开箱即用 WorkBuddy 提示词指引
├── manifest.json                       # 账号摘要、时间范围、会话/朋友圈统计、缺失媒体明细
├── 朋友圈/
│   ├── 按月汇总/
│   │   └── YYYY-MM.md                  # 正文、时间、地点、互动与本地图片相对路径
│   ├── 原始数据.jsonl                   # 结构化记录
│   └── 图片/                           # 还原后的高清原图
├── 聊天记录/
│   └── <好友备注名或群名>/
│       ├── 对话.md                     # 带 [我]/[对方] 与时间戳的纯文字对话 + 图片链接
│       ├── 原始数据.jsonl
│       └── 图片/
└── 用户画像卡片/
    └── <好友备注名>.md                 # 互动频次、最近沟通时段、精选摘录与朋友圈动态
```

同时随应用内置一份 **10 分钟脱敏样例体验包**，供未连接微信的新手一键生成样例目录体验完整流程。

## 7. v0.1 交付路线图

- **切片 1**：裁剪 Rust 核心、合规门禁脚本与 Tauri 2 + React 双端空壳跑通。
- **切片 2**：Windows 微信 4.x 红黄绿安全版本门禁、一次取钥本机缓存与只读连接。
- **切片 3**：macOS 3 步权限向导、5 秒防挂死探测、本地密钥导入与朋友圈双通道原图还原。
- **切片 3B（并行非阻塞预研）**：macOS 免关 SIP 纯自研临时取钥实机可行性验证。
- **切片 4**：极简四栏磨砂界面与朋友圈九宫格预览（双端真机首版截图）。
- **切片 5**：WorkBuddy 一键干净资产包导出引擎（含每周增量与脱敏样例包）。
- **切片 6**：双端纯净安装包（免商业加密壳）、双端真机黑盒验收与 GitHub 公开预发。
