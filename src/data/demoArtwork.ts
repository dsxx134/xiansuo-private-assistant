/**
 * 100% 洁净自研的内联 SVG 脱敏演示视觉卡片（1:1 正方形构图，适配九宫格无裁切，离线零外链、零第三方素材、零隐私泄露）。
 */

interface ArtworkSpec {
  bgFrom: string;
  bgTo: string;
  accent: string;
  accentSoft: string;
  tag: string;
  title: string;
  subtitle: string;
  motif:
    | "westlake"
    | "whiteboard"
    | "notes"
    | "workspace"
    | "coffee"
    | "chart"
    | "books"
    | "sunset"
    | "checklist"
    | "calendar"
    | "mindmap"
    | "tea";
}

function renderMotif(motif: ArtworkSpec["motif"], accent: string, accentSoft: string): string {
  switch (motif) {
    case "westlake":
      return `
        <circle cx="445" cy="175" r="56" fill="${accentSoft}" />
        <circle cx="445" cy="175" r="30" fill="${accent}" opacity="0.88" />
        <path d="M0 370 Q150 286 300 344 T600 318 L600 600 L0 600 Z" fill="${accent}" opacity="0.22" />
        <path d="M0 422 Q190 364 370 412 T600 392 L600 600 L0 600 Z" fill="${accent}" opacity="0.34" />
        <path d="M90 442 Q300 402 510 442" stroke="#ffffff" stroke-opacity="0.5" stroke-width="4" fill="none" stroke-linecap="round" />
      `;
    case "whiteboard":
      return `
        <rect x="56" y="148" width="488" height="252" rx="24" fill="#ffffff" fill-opacity="0.86" />
        <rect x="86" y="186" width="122" height="72" rx="14" fill="${accentSoft}" stroke="${accent}" stroke-width="2.5" />
        <rect x="239" y="186" width="122" height="72" rx="14" fill="${accentSoft}" stroke="${accent}" stroke-width="2.5" />
        <rect x="392" y="186" width="122" height="72" rx="14" fill="${accent}" opacity="0.88" />
        <path d="M208 222 L239 222 M361 222 L392 222" stroke="${accent}" stroke-width="4" stroke-linecap="round" />
        <rect x="86" y="292" width="268" height="16" rx="8" fill="${accent}" opacity="0.3" />
        <rect x="86" y="324" width="206" height="14" rx="7" fill="${accent}" opacity="0.2" />
        <rect x="86" y="352" width="320" height="14" rx="7" fill="${accent}" opacity="0.16" />
      `;
    case "notes":
      return `
        <rect x="70" y="142" width="460" height="266" rx="26" fill="#ffffff" fill-opacity="0.88" />
        <rect x="104" y="182" width="166" height="16" rx="8" fill="${accent}" opacity="0.78" />
        <rect x="104" y="218" width="388" height="12" rx="6" fill="#0f172a" opacity="0.14" />
        <rect x="104" y="246" width="340" height="12" rx="6" fill="#0f172a" opacity="0.12" />
        <rect x="104" y="274" width="366" height="12" rx="6" fill="#0f172a" opacity="0.12" />
        <rect x="104" y="318" width="118" height="48" rx="14" fill="${accentSoft}" />
        <rect x="240" y="318" width="118" height="48" rx="14" fill="${accentSoft}" />
        <rect x="376" y="318" width="118" height="48" rx="14" fill="${accent}" opacity="0.85" />
      `;
    case "workspace":
      return `
        <rect x="64" y="150" width="472" height="256" rx="22" fill="#0f172a" fill-opacity="0.86" />
        <circle cx="96" cy="180" r="7" fill="#fb7185" />
        <circle cx="120" cy="180" r="7" fill="#fbbf24" />
        <circle cx="144" cy="180" r="7" fill="#34d399" />
        <rect x="92" y="212" width="134" height="164" rx="14" fill="#1e293b" />
        <rect x="244" y="212" width="264" height="74" rx="14" fill="${accent}" opacity="0.38" />
        <rect x="244" y="300" width="124" height="76" rx="14" fill="#1e293b" />
        <rect x="384" y="300" width="124" height="76" rx="14" fill="#1e293b" />
      `;
    case "coffee":
      return `
        <circle cx="300" cy="282" r="118" fill="#ffffff" fill-opacity="0.45" />
        <circle cx="300" cy="282" r="88" fill="#ffffff" fill-opacity="0.92" />
        <circle cx="300" cy="282" r="66" fill="${accent}" opacity="0.8" />
        <path d="M270 272 Q300 240 330 272 Q300 304 270 272 Z" fill="#ffffff" fill-opacity="0.74" />
        <rect x="382" y="266" width="46" height="30" rx="15" fill="#ffffff" fill-opacity="0.9" />
      `;
    case "chart":
      return `
        <rect x="62" y="148" width="476" height="258" rx="24" fill="#ffffff" fill-opacity="0.88" />
        <rect x="108" y="302" width="54" height="72" rx="12" fill="${accent}" opacity="0.34" />
        <rect x="184" y="262" width="54" height="112" rx="12" fill="${accent}" opacity="0.52" />
        <rect x="260" y="226" width="54" height="148" rx="12" fill="${accent}" opacity="0.7" />
        <rect x="336" y="196" width="54" height="178" rx="12" fill="${accent}" opacity="0.86" />
        <rect x="412" y="172" width="54" height="202" rx="12" fill="${accent}" />
        <path d="M134 282 L211 244 L287 208 L363 182 L439 158" stroke="#0f172a" stroke-opacity="0.3" stroke-width="4" fill="none" stroke-linecap="round" />
      `;
    case "books":
      return `
        <rect x="96" y="172" width="110" height="222" rx="18" fill="${accent}" opacity="0.86" />
        <rect x="224" y="196" width="110" height="198" rx="18" fill="#ffffff" fill-opacity="0.9" />
        <rect x="352" y="156" width="110" height="238" rx="18" fill="${accent}" opacity="0.5" />
        <rect x="120" y="212" width="62" height="12" rx="6" fill="#ffffff" opacity="0.8" />
        <rect x="248" y="234" width="62" height="12" rx="6" fill="${accent}" opacity="0.55" />
        <rect x="376" y="198" width="62" height="12" rx="6" fill="#ffffff" opacity="0.8" />
      `;
    case "sunset":
      return `
        <circle cx="300" cy="274" r="94" fill="#ffffff" fill-opacity="0.34" />
        <circle cx="300" cy="274" r="58" fill="#ffffff" fill-opacity="0.78" />
        <rect x="56" y="330" width="48" height="140" rx="8" fill="#0f172a" opacity="0.25" />
        <rect x="116" y="286" width="60" height="184" rx="8" fill="#0f172a" opacity="0.32" />
        <rect x="190" y="314" width="50" height="156" rx="8" fill="#0f172a" opacity="0.24" />
        <rect x="364" y="294" width="66" height="176" rx="8" fill="#0f172a" opacity="0.3" />
        <rect x="444" y="258" width="54" height="212" rx="8" fill="#0f172a" opacity="0.36" />
        <rect x="510" y="318" width="40" height="152" rx="8" fill="#0f172a" opacity="0.22" />
      `;
    case "checklist":
      return `
        <rect x="68" y="146" width="464" height="260" rx="24" fill="#ffffff" fill-opacity="0.88" />
        <circle cx="122" cy="206" r="18" fill="${accent}" />
        <rect x="162" y="196" width="322" height="20" rx="10" fill="${accent}" opacity="0.34" />
        <circle cx="122" cy="276" r="18" fill="${accent}" opacity="0.82" />
        <rect x="162" y="266" width="272" height="20" rx="10" fill="${accent}" opacity="0.25" />
        <circle cx="122" cy="346" r="18" fill="${accent}" opacity="0.62" />
        <rect x="162" y="336" width="298" height="20" rx="10" fill="${accent}" opacity="0.18" />
      `;
    case "calendar":
      return `
        <rect x="76" y="146" width="448" height="262" rx="24" fill="#ffffff" fill-opacity="0.9" />
        <rect x="76" y="146" width="448" height="62" rx="24" fill="${accent}" opacity="0.88" />
        <rect x="114" y="234" width="78" height="58" rx="12" fill="${accentSoft}" />
        <rect x="212" y="234" width="78" height="58" rx="12" fill="${accentSoft}" />
        <rect x="310" y="234" width="78" height="58" rx="12" fill="${accent}" opacity="0.72" />
        <rect x="408" y="234" width="78" height="58" rx="12" fill="${accentSoft}" />
        <rect x="114" y="312" width="176" height="58" rx="12" fill="${accentSoft}" />
        <rect x="310" y="312" width="176" height="58" rx="12" fill="${accentSoft}" />
      `;
    case "mindmap":
      return `
        <circle cx="300" cy="274" r="52" fill="${accent}" opacity="0.9" />
        <line x1="252" y1="274" x2="148" y2="206" stroke="${accent}" stroke-width="5" stroke-opacity="0.55" />
        <line x1="252" y1="274" x2="148" y2="342" stroke="${accent}" stroke-width="5" stroke-opacity="0.55" />
        <line x1="348" y1="274" x2="452" y2="206" stroke="${accent}" stroke-width="5" stroke-opacity="0.55" />
        <line x1="348" y1="274" x2="452" y2="342" stroke="${accent}" stroke-width="5" stroke-opacity="0.55" />
        <rect x="76" y="176" width="132" height="56" rx="16" fill="#ffffff" fill-opacity="0.92" />
        <rect x="76" y="316" width="132" height="56" rx="16" fill="#ffffff" fill-opacity="0.92" />
        <rect x="392" y="176" width="132" height="56" rx="16" fill="#ffffff" fill-opacity="0.92" />
        <rect x="392" y="316" width="132" height="56" rx="16" fill="#ffffff" fill-opacity="0.92" />
      `;
    case "tea":
      return `
        <rect x="82" y="174" width="436" height="226" rx="30" fill="#ffffff" fill-opacity="0.54" />
        <ellipse cx="236" cy="288" rx="84" ry="60" fill="#ffffff" fill-opacity="0.92" />
        <ellipse cx="236" cy="288" rx="60" ry="42" fill="${accent}" opacity="0.64" />
        <rect x="352" y="232" width="128" height="112" rx="18" fill="#ffffff" fill-opacity="0.9" />
        <rect x="376" y="262" width="80" height="14" rx="7" fill="${accent}" opacity="0.52" />
        <rect x="376" y="292" width="60" height="12" rx="6" fill="${accent}" opacity="0.32" />
      `;
  }
}

function escapeXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function createEditorialCardDataUri(spec: ArtworkSpec): string {
  const motifMarkup = renderMotif(spec.motif, spec.accent, spec.accentSoft);
  const svg = `
<svg xmlns="http://www.w3.org/2000/svg" width="600" height="600" viewBox="0 0 600 600">
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="${spec.bgFrom}" />
      <stop offset="100%" stop-color="${spec.bgTo}" />
    </linearGradient>
    <linearGradient id="veil" x1="0%" y1="58%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#0f172a" stop-opacity="0" />
      <stop offset="100%" stop-color="#0f172a" stop-opacity="0.58" />
    </linearGradient>
  </defs>
  <rect width="600" height="600" fill="url(#bg)" />
  ${motifMarkup}
  <rect width="600" height="600" fill="url(#veil)" />
  <rect x="36" y="34" width="176" height="44" rx="22" fill="#ffffff" fill-opacity="0.9" />
  <text x="124" y="62" text-anchor="middle" font-family="PingFang SC, Microsoft YaHei, sans-serif" font-size="18" font-weight="700" fill="#0f172a">${escapeXml(spec.tag)}</text>
  <text x="36" y="510" font-family="PingFang SC, Microsoft YaHei, sans-serif" font-size="32" font-weight="700" fill="#ffffff">${escapeXml(spec.title)}</text>
  <text x="36" y="550" font-family="PingFang SC, Microsoft YaHei, sans-serif" font-size="18" font-weight="500" fill="#f1f5f9" fill-opacity="0.94">${escapeXml(spec.subtitle)}</text>
</svg>`.trim();

  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
}

export const DEMO_ARTWORK = {
  salonOpening: createEditorialCardDataUri({
    bgFrom: "#d9f4ee",
    bgTo: "#84d2c5",
    accent: "#0f766e",
    accentSoft: "#ccfbf1",
    tag: "线下沙龙 · 01",
    title: "杭州私域共创晨会",
    subtitle: "脱敏演示 · 现场工作流梳理",
    motif: "westlake",
  }),
  whiteboardFlow: createEditorialCardDataUri({
    bgFrom: "#e0f2fe",
    bgTo: "#93c5fd",
    accent: "#0284c7",
    accentSoft: "#e0f2fe",
    tag: "白板架构 · 02",
    title: "个人 AI 私域飞轮",
    subtitle: "只读沉淀 → 提炼分身 → 复盘",
    motif: "whiteboard",
  }),
  personaNotes: createEditorialCardDataUri({
    bgFrom: "#fef3c7",
    bgTo: "#fcd34d",
    accent: "#b45309",
    accentSoft: "#fef3c7",
    tag: "风格校准 · 03",
    title: "AI 个人分身语气卡",
    subtitle: "提炼真实习惯，拒绝公关腔",
    motif: "notes",
  }),
  workbuddyFolder: createEditorialCardDataUri({
    bgFrom: "#dbeafe",
    bgTo: "#a5b4fc",
    accent: "#4338ca",
    accentSoft: "#e0e7ff",
    tag: "目录规范 · 04",
    title: "WorkBuddy 五目录",
    subtitle: "01_原始微信资产 到 05_复盘",
    motif: "workspace",
  }),
  morningCoffee: createEditorialCardDataUri({
    bgFrom: "#ffedd5",
    bgTo: "#fdba74",
    accent: "#9a3412",
    accentSoft: "#ffedd5",
    tag: "日常记录 · 05",
    title: "早起 30 分钟梳理",
    subtitle: "手冲咖啡 + 客户真问题清单",
    motif: "coffee",
  }),
  weeklyMetrics: createEditorialCardDataUri({
    bgFrom: "#dcfce7",
    bgTo: "#86efac",
    accent: "#15803d",
    accentSoft: "#dcfce7",
    tag: "复盘看板 · 06",
    title: "连续四周互动回升",
    subtitle: "脱敏曲线 · 真实内容有温度",
    motif: "chart",
  }),
  readingList: createEditorialCardDataUri({
    bgFrom: "#ede9fe",
    bgTo: "#c4b5fd",
    accent: "#6d28d9",
    accentSoft: "#ede9fe",
    tag: "书单笔记 · 07",
    title: "本周精读案例拆解",
    subtitle: "好素材藏在每天的对话里",
    motif: "books",
  }),
  eveningCity: createEditorialCardDataUri({
    bgFrom: "#fce7f3",
    bgTo: "#fda4af",
    accent: "#be123c",
    accentSoft: "#ffe4e6",
    tag: "下班随拍 · 08",
    title: "钱塘江晚风与日落",
    subtitle: "脱敏演示 · 慢下来才有判断",
    motif: "sunset",
  }),
  deliveryChecklist: createEditorialCardDataUri({
    bgFrom: "#ccfbf1",
    bgTo: "#5eead4",
    accent: "#0f766e",
    accentSoft: "#ccfbf1",
    tag: "交付清单 · 09",
    title: "每周 30 分钟清单",
    subtitle: "增量 5 分钟 · 润色 15 分钟",
    motif: "checklist",
  }),
  teaMeeting: createEditorialCardDataUri({
    bgFrom: "#ecfccb",
    bgTo: "#bef264",
    accent: "#4d7c0f",
    accentSoft: "#ecfccb",
    tag: "茶室访谈",
    title: "老客户深度复盘",
    subtitle: "记录最在意的 3 个决策顾虑",
    motif: "tea",
  }),
  sprintCalendar: createEditorialCardDataUri({
    bgFrom: "#e0e7ff",
    bgTo: "#93c5fd",
    accent: "#1d4ed8",
    accentSoft: "#dbeafe",
    tag: "排期节奏",
    title: "12 月内容与排期",
    subtitle: "每周四固定更新 1 篇实战",
    motif: "calendar",
  }),
  mindmapBoard: createEditorialCardDataUri({
    bgFrom: "#f3e8ff",
    bgTo: "#d8b4fe",
    accent: "#7e22ce",
    accentSoft: "#f3e8ff",
    tag: "画像梳理",
    title: "A/B/C/D 潜客图谱",
    subtitle: "按真实需求分级，不群发打扰",
    motif: "mindmap",
  }),
};
