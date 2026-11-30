import { StrictMode } from "react";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import {
  DEMO_VALID_KEY_HEX,
  evaluateLocalRuntimeState,
  parseInitialUiPreset,
} from "./lib/demoScene";

interface MockTauriInternals {
  invoke: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;
}

function installMockTauriInvoke(
  impl: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>
) {
  const invokeSpy = vi.fn(impl);
  (window as unknown as { __TAURI_INTERNALS__?: MockTauriInternals }).__TAURI_INTERNALS__ = {
    invoke: invokeSpy,
  };
  return invokeSpy;
}

afterEach(() => {
  window.history.replaceState({}, "", "/");
  document.documentElement.classList.remove("dark");
  delete (window as unknown as { __TAURI_INTERNALS__?: MockTauriInternals })
    .__TAURI_INTERNALS__;
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("demoScene presets and 4-state evaluator", () => {
  it("parses IPC-570 screenshot presets without mutating theme overrides", () => {
    expect(parseInitialUiPreset("?scene=win-overview")).toMatchObject({
      demoMode: true,
      activeTab: "overview",
      platform: "windows",
      demoState: "ready",
      darkMode: false,
    });
    expect(parseInitialUiPreset("?scene=mac-fda")).toMatchObject({
      demoMode: true,
      activeTab: "overview",
      platform: "macos",
      demoState: "env_unready",
    });
    expect(parseInitialUiPreset("?scene=moments-grid&theme=dark")).toMatchObject({
      demoMode: true,
      activeTab: "moments",
      darkMode: true,
    });
  });

  it("evaluates all 4 contract states faithfully", () => {
    expect(
      evaluateLocalRuntimeState({
        platform: "macos",
        dataDirExists: true,
        fullDiskAccessGranted: false,
      }).state
    ).toBe("env_unready");

    expect(
      evaluateLocalRuntimeState({
        platform: "windows",
        dataDirExists: true,
        wechatVersion: "3.9.12.15",
        dbKeyHex: DEMO_VALID_KEY_HEX,
      }).state
    ).toBe("version_gated");

    expect(
      evaluateLocalRuntimeState({
        platform: "windows",
        dataDirExists: true,
        wechatVersion: "4.0.3.22",
        dbKeyHex: "not-a-valid-key",
      }).state
    ).toBe("key_missing_or_invalid");

    expect(
      evaluateLocalRuntimeState({
        platform: "windows",
        dataDirExists: true,
        wechatVersion: "4.0.3.22",
        dbKeyHex: DEMO_VALID_KEY_HEX,
      }).state
    ).toBe("ready");
  });
});

describe("Xiansuo Private Assistant clean-room 4-nav UI", () => {
  it("renders 4 navigation sections, offline reassurance banner, hides mock badges when unready, and toggles light/dark frosted theme", async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(screen.getByText("线索 AI 私域助手")).toBeInTheDocument();
    expect(screen.getByText("100% 本地离线只读 · 零云端上传")).toBeInTheDocument();

    const nav = screen.getByRole("tablist", { name: "主导航栏" });
    const chatsTab = within(nav).getByRole("tab", { name: /聊天记录/ });
    const momentsTab = within(nav).getByRole("tab", { name: /朋友圈/ });
    expect(within(nav).getByRole("tab", { name: /概览/ })).toBeInTheDocument();
    expect(chatsTab).toBeInTheDocument();
    expect(momentsTab).toBeInTheDocument();
    expect(within(nav).getByRole("tab", { name: /导出任务/ })).toBeInTheDocument();

    // Non-demo unready state should not show misleading mock counts in sidebar
    expect(within(chatsTab).queryByText("3")).not.toBeInTheDocument();
    expect(within(momentsTab).queryByText("3")).not.toBeInTheDocument();

    expect(document.documentElement.classList.contains("dark")).toBe(false);
    await user.click(screen.getByRole("button", { name: /切换深色磨砂/ }));
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    await user.click(screen.getByRole("button", { name: /切换浅色磨砂/ }));
    expect(document.documentElement.classList.contains("dark")).toBe(false);
  });

  it("B1: renders macOS 3-step FDA guide directly on live macOS host and rechecks via real health_check without fake green demo jump", async () => {
    const user = userEvent.setup();
    const invokeSpy = installMockTauriInvoke(async (cmd) => {
      if (cmd === "health_check") {
        return {
          appName: "线索 AI 私域助手",
          appVersion: "0.1.0",
          platform: "macos",
          arch: "aarch64",
          readOnlyMode: true,
          state: "env_unready",
          summary: "未授予 macOS 完全磁盘访问权限，请先完成授权。",
          nextAction: "打开系统设置授予完全磁盘访问权限后点击复检。",
          checks: [
            {
              id: "full_disk_access",
              label: "完全磁盘访问权限",
              passed: false,
              detail: "尚未授予完全磁盘访问权限",
            },
          ],
        };
      }
      if (cmd === "get_engine_capabilities") {
        return {
          productName: "线索 AI 私域助手",
          readOnlySqlcipher: true,
          pureDiskImageKeys: true,
          zeroProcessInjection: true,
          windowsDbKeySupported: false,
          supportedStates: ["env_unready", "version_gated", "key_missing_or_invalid", "ready"],
        };
      }
      throw new Error(`Unexpected IPC command: ${cmd}`);
    });

    render(<App />);

    await waitFor(() => {
      expect(
        screen.getByText("授予「完全磁盘访问权限」以只读读取本地微信资产")
      ).toBeInTheDocument();
    });
    expect(screen.queryByText(/尚未检测到本机微信 4\.x 本地数据目录/)).not.toBeInTheDocument();
    expect(screen.queryByText("脱敏演示模式")).not.toBeInTheDocument();

    const healthCallsBefore = invokeSpy.mock.calls.filter(([cmd]) => cmd === "health_check").length;
    await user.click(screen.getByRole("button", { name: "我已勾选，立即复检权限" }));

    await waitFor(() => {
      const healthCallsAfter = invokeSpy.mock.calls.filter(([cmd]) => cmd === "health_check").length;
      expect(healthCallsAfter).toBeGreaterThan(healthCallsBefore);
    });

    // Must remain honestly in live env_unready rather than flipping to fake ready demo mode
    expect(
      screen.getByText("授予「完全磁盘访问权限」以只读读取本地微信资产")
    ).toBeInTheDocument();
    expect(screen.queryByText("林致远（演示账号）")).not.toBeInTheDocument();
    expect(screen.queryByText("脱敏演示模式")).not.toBeInTheDocument();
  });

  it("B2: enforces Fail-Closed red-light version gate on live Windows host without yellow bypass or fake demo jump", async () => {
    installMockTauriInvoke(async (cmd) => {
      if (cmd === "health_check") {
        return {
          appName: "线索 AI 私域助手",
          appVersion: "0.1.0",
          platform: "windows",
          arch: "x86_64",
          readOnlyMode: true,
          state: "version_gated",
          summary: "未检测到已验证的微信 4.x 版本，命中红灯拦截，已停止后续取钥操作。",
          nextAction: "请先升级到微信 4.0.x 绿灯区间版本后重新自检。",
          checks: [
            {
              id: "data_dir",
              label: "本地微信数据目录",
              passed: true,
              detail: "已检测到本地微信数据目录结构（纯只读探测）",
            },
            {
              id: "version_gate",
              label: "微信版本安全门禁",
              passed: false,
              detail: "未提供有效微信版本号，按红灯拦截处理",
            },
          ],
        };
      }
      if (cmd === "get_engine_capabilities") {
        return {
          productName: "线索 AI 私域助手",
          readOnlySqlcipher: true,
          pureDiskImageKeys: true,
          zeroProcessInjection: true,
          windowsDbKeySupported: true,
          supportedStates: ["env_unready", "version_gated", "key_missing_or_invalid", "ready"],
        };
      }
      throw new Error(`Unexpected IPC command: ${cmd}`);
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("红灯安全拦截（不可绕过）")).toBeInTheDocument();
    });
    expect(screen.getByText("命中微信版本红灯安全拦截，已停止敏感读取")).toBeInTheDocument();
    expect(screen.getByText(/红灯拦截不可强行绕过/)).toBeInTheDocument();

    // Must never display demo version toggles, yellow checkbox, or bypass confirm button
    expect(screen.queryByText(/4\.2\.0\.1/)).not.toBeInTheDocument();
    expect(screen.queryByText(/3\.9\.12\.15/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /确认风险并放行只读连接/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
    expect(screen.queryByText("脱敏演示模式")).not.toBeInTheDocument();
  });

  it("B3: exposes the 10-minute sample pack in env_unready state without raw backticks and with honest slice-5 notice", async () => {
    const user = userEvent.setup();
    render(<App />);

    // Default initial live-preview state is env_unready (not connected)
    const sampleSection = screen.getByLabelText("10 分钟脱敏样例体验包");
    expect(sampleSection).toBeInTheDocument();

    await user.click(within(sampleSection).getByRole("button", { name: "生成 10 分钟样例包" }));

    await waitFor(() => {
      expect(within(sampleSection).getByText(/当前为前端界面演练预览，真实本地写盘将在切片 5 导出引擎接入/)).toBeInTheDocument();
    });
    expect(sampleSection.textContent).not.toContain("`");
    expect(sampleSection.querySelector("code")?.textContent).toBe(
      "~/我的AI私域系统/01_原始微信资产/样例体验包/"
    );
  });

  it("covers all 4 demo onboarding states including honest yellow-acknowledged ready badge and non-echoing key validation", async () => {
    const user = userEvent.setup();
    render(<App />);

    // 1. macOS env_unready 3-step Full Disk Access guide (demo)
    await user.click(screen.getByRole("button", { name: /苹果 macOS 端/ }));
    await user.click(screen.getByRole("button", { name: /环境未就绪/ }));
    expect(
      screen.getByText("授予「完全磁盘访问权限」以只读读取本地微信资产")
    ).toBeInTheDocument();
    expect(screen.getByText(/macOS 零命令行 3 步权限向导/)).toBeInTheDocument();

    // 2. Windows version_gated: yellow requires explicit checkbox, red blocks outright
    await user.click(screen.getByRole("button", { name: /版本门禁/ }));
    const confirmBtn = screen.getByRole("button", { name: /确认风险并放行只读连接/ });
    expect(confirmBtn).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "红灯拦截" }));
    expect(screen.getByText(/检测到旧版微信 3\.x/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "黄灯待确认" }));
    const ackBox = screen.getByRole("checkbox");
    await user.click(ackBox);
    const unlockedConfirmBtn = screen.getByRole("button", { name: /确认风险并放行只读连接/ });
    expect(unlockedConfirmBtn).toBeEnabled();
    await user.click(unlockedConfirmBtn);
    expect(screen.getByText("林致远（演示账号）")).toBeInTheDocument();
    // Honest yellow-acknowledged badge rather than hardcoded green-light 4.0.3.22
    expect(screen.getByText("微信 4.2.0.1 · 黄灯已确认")).toBeInTheDocument();

    // 3. key_missing_or_invalid: rejects invalid format without echoing secret, unlocks with valid 64-hex key
    await user.click(screen.getByRole("button", { name: /等待密钥/ }));
    const keyInput = screen.getByLabelText(/输入 64 位十六进制只读密钥/);
    await user.type(keyInput, "secret-bad-token-999");
    await user.click(screen.getByRole("button", { name: "校验并连接" }));
    const alertBox = screen.getByRole("alert");
    expect(alertBox).toHaveTextContent(/密钥格式不合法/);
    expect(alertBox).not.toHaveTextContent("secret-bad-token-999");

    await user.click(screen.getByRole("button", { name: "填入演示只读密钥" }));
    await user.click(screen.getByRole("button", { name: "校验并连接" }));

    // 4. ready state via green-light preset shows connected account overview
    expect(screen.getByText("林致远（演示账号）")).toBeInTheDocument();
  });

  it("supports conservative chat multi-select, real-time search with empty preview recovery, and message bubbles", async () => {
    const user = userEvent.setup();
    window.history.replaceState({}, "", "/?scene=chats-preview");
    render(<App />);

    // Default conservative selection: 3 recommended 1-on-1 friends, NOT group chats
    expect(screen.getByText("已选 3 个导出会话")).toBeInTheDocument();
    const groupCheckbox = screen.getByRole("checkbox", {
      name: /勾选导出会话：杭州 AI 私域共创群/,
    });
    expect(groupCheckbox).toHaveAttribute("data-state", "unchecked");

    // Conversation preview displays [我] / [对方] badges and quoted reply
    expect(screen.getAllByText("[我]").length).toBeGreaterThan(0);
    expect(screen.getAllByText("[对方]").length).toBeGreaterThan(0);
    expect(screen.getByText(/引用 陈默 · 产品顾问/)).toBeInTheDocument();

    // Real-time search filters list and clears right pane when empty
    const searchInput = screen.getByLabelText("搜索好友与群聊");
    await user.type(searchInput, "不存在的联系人XYZ");
    expect(screen.getByText(/没有匹配「不存在的联系人XYZ」的好友或群聊/)).toBeInTheDocument();
    expect(screen.getByText("从左侧选择任意会话即可离线预览聊天记录")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "重置筛选条件" }));
    await user.type(searchInput, "周岚");
    expect(screen.getByRole("heading", { name: "周岚 · 品牌主理人" })).toBeInTheDocument();
    expect(screen.queryByText("许明 · 供应链伙伴")).not.toBeInTheDocument();

    // Toggle selection updates count
    await user.click(screen.getByRole("checkbox", { name: /勾选导出会话：周岚/ }));
    expect(screen.getByText("已选 2 个导出会话")).toBeInTheDocument();
  });

  it("supports moments scope/date filters, 9-grid lightbox, and honest unavailable placeholder", async () => {
    const user = userEvent.setup();
    window.history.replaceState({}, "", "/?scene=moments-grid");
    render(<App />);

    // Default '我的朋友圈' shows 9-grid post and honest unavailable placeholder
    expect(screen.getByTestId("unavailable-media-placeholder")).toHaveTextContent(
      "本地未缓存且原链接已失效"
    );

    // Clicking an available 9-grid image opens the Radix Dialog lightbox
    await user.click(screen.getByRole("button", { name: "查看大图：杭州私域共创晨会" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("杭州私域共创晨会")).toBeInTheDocument();
    expect(within(dialog).getByText("1 / 9")).toBeInTheDocument();

    await user.click(within(dialog).getByRole("button", { name: "下一张" }));
    expect(within(dialog).getByText("2 / 9")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "关闭大图预览" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Switch to '指定好友' filters to friend posts
    await user.click(screen.getByRole("button", { name: "指定好友" }));
    expect(screen.getByText(/周末把近半年高价值单聊沉淀成了用户画像卡片/)).toBeInTheDocument();

    // Date filter narrows visible posts
    const startInput = screen.getByLabelText("开始日期");
    fireEvent.change(startInput, { target: { value: "2026-11-20" } });
    expect(screen.getByText("当前筛选区间暂无朋友圈动态")).toBeInTheDocument();
  });

  it("B4: blocks empty targetDir, normalizes Windows backslashes, and completes export cleanly under StrictMode with zero console.error", () => {
    vi.useFakeTimers();
    const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    window.history.replaceState({}, "", "/?scene=export-dark");

    render(
      <StrictMode>
        <App />
      </StrictMode>
    );

    // Dark theme preset applied
    expect(document.documentElement.classList.contains("dark")).toBe(true);

    // Empty / whitespace targetDir must disable Start Export and show alert
    const dirInput = screen.getByLabelText("WorkBuddy 本地资产目录");
    fireEvent.change(dirInput, { target: { value: "   " } });
    expect(screen.getByRole("button", { name: "开始离线导出" })).toBeDisabled();
    expect(screen.getByRole("alert")).toHaveTextContent(/请填写有效的本地目标目录路径/);

    // Windows trailing backslashes normalize cleanly
    fireEvent.change(dirInput, { target: { value: "D:\\WorkBuddy\\01_原始微信资产\\\\" } });
    expect(screen.getByRole("button", { name: "开始离线导出" })).toBeEnabled();
    fireEvent.click(screen.getByRole("radio", { name: /每周增量导出/ }));
    expect(screen.getByText(/实际写入位置：/).textContent).toContain(
      "D:\\WorkBuddy\\01_原始微信资产/每周增量/"
    );

    // Cancel path: start -> cancel mid-flight -> clean cancellation feedback
    fireEvent.click(screen.getByRole("button", { name: "开始离线导出" }));
    expect(screen.getByRole("button", { name: "取消导出" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "取消导出" }));
    expect(
      screen.getByText(/导出任务已由用户主动取消，已清理半残临时产物/)
    ).toBeInTheDocument();

    // Success path under StrictMode: restart -> advance timers to 100% -> zero React setState errors
    fireEvent.click(screen.getByRole("button", { name: "重新开始离线导出" }));
    act(() => {
      vi.advanceTimersByTime(1500);
    });
    expect(screen.getByText(/导出成功：已写入/)).toBeInTheDocument();
    expect(screen.getByText(/诚实对账：1 张「本地未缓存且原链接已失效」图片/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "一键打开输出目录" }));
    expect(screen.getByText(/目标输出目录已就绪：/)).toBeInTheDocument();

    expect(consoleErrorSpy).not.toHaveBeenCalled();
  });
});
