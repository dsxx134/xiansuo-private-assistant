#!/usr/bin/env node
/**
 * 线索 AI 私域助手本地与 CI 零外部依赖合规门禁脚本。
 *
 * 校验内容：
 * 1. 全仓库目录树禁止出现任何非商用/进程注入/GPL 禁区路径；
 * 2. 源码与配置零禁用符号（零 macos/linux key helper、零 image_download/shellcode、零 weflow-silk、零 Moect、零商业加密壳）；
 * 3. MIT 声明核验（保留 `crates/xpa-native/src/windows_db_key/LICENSE`）；
 * 4. 基于 `cargo metadata --format-version 1` 的全部构建依赖 SPDX 许可白名单硬校验（拦死 GPL/AGPL/LGPL/CC-BY-NC/未知许可）；
 * 5. Tauri Rust crate 与前端 `@tauri-apps/api` / `@tauri-apps/cli` 主次版本（major.minor）一致性校验；
 * 6. 防隐私泄露扫描（拦截真实微信号、个人用户路径、明文私钥/令牌与生产密钥泄漏）。
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const ALLOWED_LICENSES = new Set([
  "MIT",
  "Apache-2.0",
  "Apache-2.0 WITH LLVM-exception",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "Zlib",
  "Unicode-3.0",
  "Unlicense",
  "MPL-2.0",
  "CDLA-Permissive-2.0",
  "BSL-1.0",
  "0BSD",
  "CC0-1.0",
  "MIT-0",
]);

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "target",
  "dist",
  "dist-ssr",
  ".hifox-task",
  ".scratch",
]);

// 这 4 份治理文档与本门禁脚本自身记录了禁区名称，允许文档文字提及但不豁免路径与密钥扫描。
const SYMBOL_DOC_ALLOWLIST = new Set([
  "AGENTS.md",
  "docs/architecture.md",
  "sources.lock.json",
  "THIRD_PARTY_NOTICES.md",
  "scripts/check-compliance.mjs",
]);

const FORBIDDEN_PATH_TOKENS = [
  "macos_key_helper",
  "linux_key_helper",
  "image_download",
  "hook.rs",
  "shellcode.rs",
  "weflow-silk",
  "weflow_silk",
  "moect",
];

const FORBIDDEN_CODE_PATTERNS = [
  { name: "macos_key_helper", regex: /\bmacos_key_helper\b/i },
  { name: "linux_key_helper", regex: /\blinux_key_helper\b/i },
  { name: "image_download", regex: /\bimage_download\b/i },
  { name: "hook.rs", regex: /\bhook\.rs\b/i },
  { name: "image_key_scan", regex: /\bimage_key_scan\b/i },
  { name: "WriteProcessMemory", regex: /\bWriteProcessMemory\b/ },
  { name: "CreateRemoteThread", regex: /\bCreateRemoteThread\b/ },
  { name: "VirtualAllocEx", regex: /\bVirtualAllocEx\b/ },
  { name: "shellcode", regex: /\bshellcode\b/i },
  { name: "weflow-silk", regex: /\bweflow[-_]silk\b/i },
  { name: "Moect", regex: /\b(?:mofan6|moect)\b/i },
  { name: "commercial_packer", regex: /神盾加固/ },
];

const TEXT_EXTENSIONS = new Set([
  ".rs",
  ".toml",
  ".ts",
  ".tsx",
  ".js",
  ".mjs",
  ".cjs",
  ".json",
  ".yml",
  ".yaml",
  ".md",
  ".html",
  ".css",
  ".txt",
  ".sh",
  ".ps1",
]);

const SYNTHETIC_WXID_PREFIXES = [
  "wxid_test",
  "wxid_demo",
  "wxid_sample",
  "wxid_mock",
  "wxid_fake",
  "wxid_alice",
  "wxid_bob",
  "wxid_carol",
  "wxid_dave",
  "wxid_eve",
  "wxid_me",
  "wxid_abc",
  "wxid_user",
  "wxid_peer",
  "wxid_friend",
  "wxid_sender",
  "wxid_owner",
  "wxid_bench",
  "wxid_benchme",
  "wxid_synthetic",
];

function walkFiles(dir, relBase = "") {
  const results = [];
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const abs = path.join(dir, entry.name);
    const rel = relBase ? `${relBase}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      results.push({ abs, rel, isDir: true });
      results.push(...walkFiles(abs, rel));
    } else if (entry.isFile()) {
      results.push({ abs, rel, isDir: false });
    }
  }
  return results;
}

/**
 * 解析并评估 SPDX 许可表达式（支持 OR / AND / 括号 / WITH / 历史 `/` 分隔符）。
 */
function tokenizeSpdx(expr) {
  const tokens = [];
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === "(" || ch === ")") {
      tokens.push({ type: ch, value: ch });
      i += 1;
      continue;
    }
    if (ch === "/") {
      tokens.push({ type: "OR", value: "OR" });
      i += 1;
      continue;
    }
    let start = i;
    while (i < expr.length && !/[\s()/]/.test(expr[i])) {
      i += 1;
    }
    const word = expr.slice(start, i);
    if (word === "OR" || word === "AND" || word === "WITH") {
      tokens.push({ type: word, value: word });
    } else {
      tokens.push({ type: "ID", value: word });
    }
  }
  return tokens;
}

function isSpdxAllowed(rawExpr) {
  if (!rawExpr || typeof rawExpr !== "string" || !rawExpr.trim()) {
    return false;
  }
  const tokens = tokenizeSpdx(rawExpr.trim());
  let pos = 0;

  function peek() {
    return tokens[pos];
  }
  function consume() {
    return tokens[pos++];
  }

  function parseOr() {
    let left = parseAnd();
    while (peek()?.type === "OR") {
      consume();
      const right = parseAnd();
      left = left || right;
    }
    return left;
  }

  function parseAnd() {
    let left = parseAtom();
    while (peek()?.type === "AND") {
      consume();
      const right = parseAtom();
      left = left && right;
    }
    return left;
  }

  function parseAtom() {
    const tok = peek();
    if (!tok) return false;
    if (tok.type === "(") {
      consume();
      const inner = parseOr();
      if (peek()?.type !== ")") {
        return false;
      }
      consume();
      return inner;
    }
    if (tok.type === "ID") {
      let id = consume().value;
      if (peek()?.type === "WITH") {
        consume();
        const exc = peek();
        if (!exc || exc.type !== "ID") return false;
        id = `${id} WITH ${consume().value}`;
      }
      return ALLOWED_LICENSES.has(id);
    }
    return false;
  }

  const ok = parseOr();
  return ok && pos === tokens.length;
}

function isLikelyPersonalWxid(token) {
  const lower = token.toLowerCase();
  if (SYNTHETIC_WXID_PREFIXES.some((prefix) => lower === prefix || lower.startsWith(`${prefix}_`) || lower.startsWith(`${prefix}0`) || lower.startsWith(`${prefix}1`))) {
    return false;
  }
  // 真实微信号通常为 wxid_ 后接 >= 10 位字母数字，测试短占位（如 wxid_a、wxid_1、wxid_t）排除
  const suffix = lower.slice(5);
  return suffix.length >= 10 && /[a-z]/.test(suffix) && /\d/.test(suffix);
}

function checkPathsAndContent(errors, stats) {
  const entries = walkFiles(REPO_ROOT);
  stats.entriesScanned = entries.length;

  for (const item of entries) {
    const lowerRel = item.rel.toLowerCase();
    for (const forbidden of FORBIDDEN_PATH_TOKENS) {
      if (lowerRel.includes(forbidden)) {
        errors.push(`[FORBIDDEN_PATH] 检测到禁区路径: ${item.rel} (命中 ${forbidden})`);
      }
    }
    if (item.isDir) continue;

    const ext = path.extname(item.rel).toLowerCase();
    if (!TEXT_EXTENSIONS.has(ext) && path.basename(item.rel) !== "LICENSE") {
      continue;
    }

    const content = fs.readFileSync(item.abs, "utf8");
    stats.textFilesScanned += 1;

    // 1. 源码与配置禁用符号扫描
    if (!SYMBOL_DOC_ALLOWLIST.has(item.rel)) {
      const lines = content.split(/\r?\n/);
      for (let idx = 0; idx < lines.length; idx += 1) {
        const line = lines[idx];
        for (const rule of FORBIDDEN_CODE_PATTERNS) {
          if (rule.regex.test(line)) {
            errors.push(
              `[FORBIDDEN_SYMBOL] ${item.rel}:${idx + 1} 命中禁用符号 ${rule.name}`
            );
          }
        }
      }
    }

    // 2. 防隐私与密钥泄露扫描（本脚本自身的模式定义行跳过）
    if (item.rel === "scripts/check-compliance.mjs") {
      continue;
    }
    const lines = content.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];

      // 真实个人微信号检测
      const wxidMatches = line.match(/\bwxid_[a-zA-Z0-9_-]{4,}\b/g);
      if (wxidMatches) {
        for (const token of wxidMatches) {
          if (isLikelyPersonalWxid(token)) {
            errors.push(
              `[PRIVACY_LEAK] ${item.rel}:${idx + 1} 疑似包含真实个人微信号: ${token}`
            );
          }
        }
      }

      // 本地个人目录路径泄露检测
      if (
        /(?:[A-Za-z]:\\Users\\|\/Users\/[A-Za-z0-9._-]+\/)/.test(line) &&
        !line.includes("/Users/<") &&
        !line.includes("C:\\Users\\<") &&
        !line.includes("/Users/alice") &&
        !line.includes("/Users/bob") &&
        !line.includes("/Users/test")
      ) {
        errors.push(
          `[PRIVACY_LEAK] ${item.rel}:${idx + 1} 包含本机个人用户目录路径`
        );
      }

      // 私钥或平台令牌泄露检测
      if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(line)) {
        errors.push(`[SECRET_LEAK] ${item.rel}:${idx + 1} 包含明文私钥片段`);
      }
      if (/\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/.test(line)) {
        errors.push(`[SECRET_LEAK] ${item.rel}:${idx + 1} 包含疑似 GitHub 令牌`);
      }
    }
  }
}

function checkWindowsDbKeyNotice(errors) {
  const noticePath = path.join(
    REPO_ROOT,
    "crates",
    "xpa-native",
    "src",
    "windows_db_key",
    "LICENSE"
  );
  if (!fs.existsSync(noticePath)) {
    errors.push(
      "[LICENSE_NOTICE_MISSING] 缺少 crates/xpa-native/src/windows_db_key/LICENSE（MIT 版权声明）"
    );
    return;
  }
  const text = fs.readFileSync(noticePath, "utf8");
  if (!text.includes("MIT License") || !text.includes("wx_key")) {
    errors.push(
      "[LICENSE_NOTICE_INVALID] crates/xpa-native/src/windows_db_key/LICENSE 缺少完整 MIT / wx_key 版权声明"
    );
  }
}

function checkRustDependencyLicenses(errors, stats) {
  const cargoToml = path.join(REPO_ROOT, "Cargo.toml");
  if (!fs.existsSync(cargoToml)) {
    errors.push("[CARGO_MISSING] 未找到工作区 Cargo.toml");
    return;
  }

  let raw;
  try {
    raw = execFileSync("cargo", ["metadata", "--format-version", "1"], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    });
  } catch (err) {
    errors.push(`[CARGO_METADATA_FAILED] cargo metadata 执行失败: ${err.message}`);
    return;
  }

  const meta = JSON.parse(raw);
  const pkgById = new Map(meta.packages.map((p) => [p.id, p]));
  const nodeById = new Map((meta.resolve?.nodes ?? []).map((n) => [n.id, n]));
  const workspaceSet = new Set(meta.workspace_members ?? []);

  // 从工作区成员出发，遍历所有正常依赖与构建依赖（排除纯 dev-only 依赖，与 cargo-about 一致）
  const visited = new Set();
  const queue = [...workspaceSet];
  while (queue.length > 0) {
    const id = queue.shift();
    if (visited.has(id)) continue;
    visited.add(id);

    const node = nodeById.get(id);
    if (!node) continue;
    for (const dep of node.deps ?? []) {
      const kinds = dep.dep_kinds ?? [];
      const isBuildOrNormal =
        kinds.length === 0 ||
        kinds.some((k) => k.kind === null || k.kind === "build");
      if (isBuildOrNormal && !visited.has(dep.pkg)) {
        queue.push(dep.pkg);
      }
    }
  }

  let thirdPartyChecked = 0;
  const tauriRustVersions = new Set();
  for (const id of visited) {
    if (workspaceSet.has(id)) continue;
    const pkg = pkgById.get(id);
    if (!pkg) continue;
    thirdPartyChecked += 1;
    if (pkg.name === "tauri") {
      tauriRustVersions.add(pkg.version);
    }

    const expr = pkg.license;
    if (!expr) {
      errors.push(
        `[RUST_LICENSE_MISSING] ${pkg.name}@${pkg.version} 缺少 SPDX license 字段（license_file=${pkg.license_file ?? "none"}）`
      );
      continue;
    }
    if (!isSpdxAllowed(expr)) {
      errors.push(
        `[RUST_LICENSE_DENIED] ${pkg.name}@${pkg.version} 许可 "${expr}" 不在宽松白名单内`
      );
    }
  }
  stats.rustBuildDepsChecked = thirdPartyChecked;
  return [...tauriRustVersions];
}

function checkJsDirectDependencyLicenses(errors, stats) {
  const jsVersions = new Map();
  const pkgJsonPath = path.join(REPO_ROOT, "package.json");
  if (!fs.existsSync(pkgJsonPath)) return jsVersions;
  const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8"));
  const directNames = [
    ...Object.keys(pkgJson.dependencies ?? {}),
    ...Object.keys(pkgJson.devDependencies ?? {}),
  ];
  const nodeModules = path.join(REPO_ROOT, "node_modules");
  if (directNames.length === 0) {
    return jsVersions;
  }
  if (!fs.existsSync(nodeModules)) {
    errors.push(
      "[JS_DEPS_MISSING] 检测到 package.json 声明了前端依赖，但缺少 node_modules，拒绝静默跳过前端依赖许可扫描（请先运行 pnpm install --frozen-lockfile）"
    );
    return jsVersions;
  }

  for (const name of directNames) {
    const depPkgPath = path.join(nodeModules, ...name.split("/"), "package.json");
    if (!fs.existsSync(depPkgPath)) {
      errors.push(
        `[JS_DEP_PACKAGE_MISSING] 缺少直接前端依赖 ${name} 的 package.json，无法验证许可`
      );
      continue;
    }
    const depPkg = JSON.parse(fs.readFileSync(depPkgPath, "utf8"));
    if (typeof depPkg.version === "string") {
      jsVersions.set(name, depPkg.version);
    }
    const lic = typeof depPkg.license === "string" ? depPkg.license : depPkg.license?.type;
    stats.jsDirectDepsChecked += 1;
    if (!lic || !isSpdxAllowed(lic)) {
      errors.push(
        `[JS_LICENSE_DENIED] ${name}@${depPkg.version ?? "unknown"} 许可 "${lic ?? "MISSING"}" 不在宽松白名单内`
      );
    }
  }
  return jsVersions;
}

function extractMajorMinor(version) {
  if (typeof version !== "string") return null;
  const match = /^(\d+)\.(\d+)\./.exec(version.trim());
  return match ? `${match[1]}.${match[2]}` : null;
}

function checkTauriVersionAlignment(errors, stats, tauriRustVersions, jsVersions) {
  if (tauriRustVersions.length !== 1) {
    errors.push(
      `[TAURI_VERSION_MISMATCH] 期望工作区解析到唯一 1 个 Rust tauri crate 版本，实际为 [${tauriRustVersions.join(", ")}]`
    );
    return;
  }
  const rustVer = tauriRustVersions[0];
  const rustMinor = extractMajorMinor(rustVer);
  if (!rustMinor) {
    errors.push(`[TAURI_VERSION_MISMATCH] 无法解析 Rust tauri 版本号: ${rustVer}`);
    return;
  }

  const requiredJsPkgs = ["@tauri-apps/api", "@tauri-apps/cli"];
  const resolvedJs = {};
  for (const pkgName of requiredJsPkgs) {
    const jsVer = jsVersions.get(pkgName);
    if (!jsVer) {
      errors.push(
        `[TAURI_VERSION_MISMATCH] 缺少前端依赖 ${pkgName} 的已安装版本，无法与 Rust tauri@${rustVer} 核对主次版本`
      );
      continue;
    }
    resolvedJs[pkgName] = jsVer;
    const jsMinor = extractMajorMinor(jsVer);
    if (jsMinor !== rustMinor) {
      errors.push(
        `[TAURI_VERSION_MISMATCH] Rust tauri@${rustVer} (${rustMinor}) 与 ${pkgName}@${jsVer} (${jsMinor ?? "invalid"}) 主次版本不一致`
      );
    }
  }
  stats.tauriVersions = `tauri=${rustVer}, api=${resolvedJs["@tauri-apps/api"] ?? "missing"}, cli=${resolvedJs["@tauri-apps/cli"] ?? "missing"}`;
}

function main() {
  const errors = [];
  const stats = {
    entriesScanned: 0,
    textFilesScanned: 0,
    rustBuildDepsChecked: 0,
    jsDirectDepsChecked: 0,
    tauriVersions: "unverified",
  };

  checkPathsAndContent(errors, stats);
  checkWindowsDbKeyNotice(errors);
  const tauriRustVersions = checkRustDependencyLicenses(errors, stats) ?? [];
  const jsVersions = checkJsDirectDependencyLicenses(errors, stats);
  checkTauriVersionAlignment(errors, stats, tauriRustVersions, jsVersions);

  if (errors.length > 0) {
    console.error("Compliance gate FAILED:");
    for (const err of errors) {
      console.error(`  - ${err}`);
    }
    console.error(
      `Summary: ${errors.length} issue(s) found (entries=${stats.entriesScanned}, files=${stats.textFilesScanned}, rustBuildDeps=${stats.rustBuildDepsChecked}, jsDirectDeps=${stats.jsDirectDepsChecked}).`
    );
    process.exit(1);
  }

  console.log(
    `Compliance gate PASSED: 0 forbidden paths, 0 forbidden symbols, 0 privacy leaks, ${stats.rustBuildDepsChecked} Rust build deps verified, ${stats.jsDirectDepsChecked} JS direct deps verified, Tauri aligned (${stats.tauriVersions}), windows_db_key MIT notice intact.`
  );
}

main();
