# Third-Party Notices & License Compliance

本项目本体以 **MIT License** 开源，严格坚持依赖许可透明、零非商用传染模块、零 GPL/AGPL 源码拷贝。

## 1. 上游可复用底座

### WeFlow (`334456777/WeFlow`)
- **固定版本**：`a52d4a14e513f94135ca6fa7f89b70192cd4f2c4`
- **主体许可**：Unlicense（公有领域）
- **使用范围**：仅复用纯只读 SQLCipher 按页内存解密、聊天/联系人/朋友圈只读解析、纯硬盘缓存图片密钥推导及基础导出能力。

### `wx_key` (`windows_db_key` 模块)
- **源码保留路径**：`crates/xpa-native/src/windows_db_key/LICENSE`
- **许可**：MIT License
- **版权声明**：
  ```text
  MIT License

  Copyright (c) 2024 wx_key

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in all
  copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
  SOFTWARE.
  ```

### `[patch.crates-io]` 已核验宽松许可补丁分支
以下两个来自 WeFlow 上游的 Rust 依赖补丁已在切片 1 逐一核验其 `Cargo.toml` 许可声明均为宽松双许可，且持续受 `scripts/check-compliance.mjs` 自动化检查约束：
1. `heic-rs`（`https://github.com/334456777/heic-rs@ea533996610641500e9cd038b5b55bc4a915abf3`）：`MIT OR Apache-2.0`（用于纯 Rust 解码微信 WXGF 4:2:2 / 4:4:4 静态图像）。
2. `sha2`（`https://github.com/334456777/hashes@e717feec478ba9f18a0942bf7bc73194284a3eb7`）：`MIT OR Apache-2.0`（用于提升 SQLCipher 页密钥派生性能）。

## 2. 明确物理剔除与零拷贝红线

以下模块和项目严禁出现在本仓库源码、依赖树或构建产物中：

1. `crates/weflow-native/src/macos_key_helper/`（CC BY-NC-SA 4.0 非商用协议）—— **100% 物理删除**
2. `crates/weflow-native/src/linux_key_helper/`（CC BY-NC-SA 4.0 非商用协议）—— **100% 物理删除**
3. `crates/weflow-core/src/image_download/`（含 `hook.rs`、`shellcode.rs` 进程注入逻辑）—— **100% 物理删除**
4. `mofan6/Moect`（GPL-3.0 强传染协议）—— **零源码、零图片、零字体拷贝**；本项目的极简四栏磨砂界面与朋友圈九宫格完全基于 React + Tailwind CSS + Radix UI 洁净自研。
5. `weflow-silk`（Skype BSD 声明语音解码）—— v0.1 暂不引入以缩小体积与简化许可清点。

## 3. 自动化许可门禁

每次构建与合并前必须通过仓库许可与禁区检查脚本，白名单仅允许宽松开源许可（MIT / Apache-2.0 / BSD-2-Clause / BSD-3-Clause / ISC / Zlib / Unicode-3.0 / Unlicense / MPL-2.0 / CDLA-Permissive-2.0 / BSL-1.0 / 0BSD / CC0-1.0 / MIT-0），任何 GPL / AGPL / CC-BY-NC 依赖或禁区路径均必须失败拦截。
