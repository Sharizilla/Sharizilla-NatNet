import { escapeHtml, safeJsonForScript } from "../security.js";

const FLORA_DIM_META = [
  {
    key: "celadon",
    num: "01",
    code: "01 // CELADON",
    en: "CELADON",
    name: "青瓷水墨",
    short: "青瓷",
    poetic: "宋窑汝瓷百圾冰裂 · 泼墨云烟金缮天宫",
    isLight: true
  },
  {
    key: "mercury",
    num: "02",
    code: "02 // MERCURY",
    en: "MERCURY",
    name: "液态水银",
    short: "水银",
    poetic: "黑洞视界引力暗房 · 超流体钛铬星环镜面",
    isLight: false
  },
  {
    key: "telemetry",
    num: "03",
    code: "03 // TELEMETRY",
    en: "TELEMETRY",
    name: "赛博点云",
    short: "点云",
    poetic: "七重天球仪星轨巨构 · 两万星钻全息矩阵",
    isLight: false
  },
  {
    key: "prism",
    num: "04",
    code: "04 // PRISM",
    en: "PRISM",
    name: "极光琉璃",
    short: "琉璃",
    poetic: "通天圣光柱丁达尔神光 · 极光绶带薄膜虹彩",
    isLight: false
  },
  {
    key: "magma",
    num: "05",
    code: "05 // MAGMA",
    en: "MAGMA",
    name: "熔岩曜石",
    short: "熔岩",
    poetic: "黑曜吸积盘裂变星核 · 四千度日冕超新星喷流",
    isLight: false
  },
  {
    key: "chimera",
    num: "06",
    code: "06 // CHIMERA",
    en: "CHIMERA",
    name: "千面融合",
    short: "千面",
    poetic: "八十八瓣异质创世神殿 · 长按蓄力奇点震屏爆发",
    isLight: false
  }
];

function buildFloraBaseCss() {
  return `
    /* === FLORA // MORPH 基础切换控件与经典模式隐藏规则（常驻轻量 CSS，~1KB） === */
    .header-meta-bar {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-wrap: wrap;
      gap: 0.55rem;
      margin-top: 0.55rem;
    }
    .header-meta-bar .user-pill {
      margin-top: 0;
    }
    .theme-switch-pill {
      display: inline-flex;
      align-items: center;
      gap: 0.42rem;
      padding: 0.28rem 0.92rem;
      border-radius: 999px;
      font-size: 0.83rem;
      font-weight: 600;
      cursor: pointer;
      border: 1px solid rgba(232, 121, 249, 0.58);
      background: linear-gradient(135deg, rgba(20, 28, 48, 0.95), rgba(91, 33, 182, 0.85));
      color: #fae8ff;
      box-shadow: 0 2px 18px rgba(192, 132, 252, 0.32);
      transition: all 0.22s cubic-bezier(0.22, 1, 0.36, 1);
      user-select: none;
    }
    .theme-switch-pill:hover {
      transform: translateY(-1px);
      border-color: #f0abfc;
      color: #ffffff;
      box-shadow: 0 4px 24px rgba(232, 121, 249, 0.55);
    }
    .theme-switch-glyph {
      font-size: 0.95rem;
      line-height: 1;
      color: #f472b6;
      transition: transform 0.4s ease;
    }
    .theme-switch-pill:hover .theme-switch-glyph {
      transform: rotate(144deg) scale(1.22);
    }

    /* 默认经典原版下彻底隐藏全部千面巨幕层（零干扰、零 WebGL 实例开销） */
    .flora-stage,
    .flora-kinetic-backdrop,
    .flora-hero-screen,
    .flora-hud-layer,
    .flora-dock,
    .flora-console-topbar {
      display: none;
    }
  `;
}

function buildFloraAssetCss() {
  return `
    /* === FLORA // MORPH v4.1 OMEGA HYPER-CATHEDRAL (静态强缓存按需加载巨幕样式) === */
    /* === 千面之花激活态：全视口创世神殿巨幕空间 === */
    html[data-theme="flora"] {
      scroll-behavior: smooth;
    }
    html[data-theme="flora"] body {
      display: block;
      position: relative;
      padding: 0;
      margin: 0;
      min-height: 100vh;
      overflow-x: hidden;
      background-color: var(--bg);
      transition: background-color 0.55s ease, color 0.4s ease;
    }

    html[data-theme="flora"] .flora-stage {
      display: block;
      position: fixed;
      inset: 0;
      width: 100vw;
      height: 100vh;
      z-index: 0;
      pointer-events: none;
      overflow: hidden;
      will-change: transform;
    }
    html[data-theme="flora"].flora-zen-active .flora-stage {
      pointer-events: auto;
      cursor: grab;
    }
    html[data-theme="flora"].flora-zen-active .flora-stage:active {
      cursor: grabbing;
    }
    #floraBgCanvas {
      width: 100%;
      height: 100%;
      display: block;
    }

    /* 贯穿整屏的 IMAX 巨幅建筑排版水印 */
    html[data-theme="flora"] .flora-kinetic-backdrop {
      display: flex;
      align-items: center;
      justify-content: center;
      position: fixed;
      inset: 0;
      z-index: 1;
      pointer-events: none;
      overflow: hidden;
      mix-blend-mode: screen;
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .flora-kinetic-backdrop {
      mix-blend-mode: multiply;
    }
    .flora-kinetic-word {
      font-family: Georgia, "Times New Roman", serif;
      font-size: clamp(4.5rem, 15.8vw, 16.5rem);
      font-weight: 700;
      letter-spacing: 0.36em;
      padding-left: 0.36em;
      color: var(--flora-hud-fg);
      opacity: 0.05;
      white-space: nowrap;
      user-select: none;
      transform: scale(1);
      transition: opacity 0.85s cubic-bezier(0.16, 1, 0.3, 1), letter-spacing 1.3s cubic-bezier(0.16, 1, 0.3, 1), transform 1.3s cubic-bezier(0.16, 1, 0.3, 1);
    }
    .flora-kinetic-word.burst {
      opacity: 0.24;
      letter-spacing: 0.54em;
      padding-left: 0.54em;
      transform: scale(1.06);
    }

    /* 首屏 100vw × 100vh 无遮挡巨幕互动展厅 */
    html[data-theme="flora"] .flora-hero-screen {
      display: flex;
      flex-direction: column;
      justify-content: flex-end;
      position: relative;
      width: 100%;
      height: 100vh;
      height: 100svh;
      min-height: 600px;
      z-index: 2;
      cursor: grab;
      user-select: none;
      padding: 1.5rem 2.2rem 5.4rem;
      transition: opacity 0.42s cubic-bezier(0.22, 1, 0.36, 1), transform 0.42s cubic-bezier(0.22, 1, 0.36, 1);
    }
    html[data-theme="flora"] .flora-hero-screen:active {
      cursor: grabbing;
    }
    html[data-theme="flora"].flora-zen-active .flora-hero-screen {
      opacity: 0;
      pointer-events: none;
      transform: translateY(16px);
    }

    .flora-hero-footer {
      display: flex;
      align-items: flex-end;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 0.85rem;
      width: 100%;
      pointer-events: none;
    }
    .flora-quick-strip {
      display: inline-flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.42rem;
      pointer-events: auto;
      padding: 0.42rem 0.64rem;
      border-radius: 16px;
      background: var(--flora-glass-pill);
      border: 1px solid var(--border);
      backdrop-filter: blur(14px) saturate(145%);
      -webkit-backdrop-filter: blur(14px) saturate(145%);
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.38);
    }
    .flora-quick-tag {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.66rem;
      letter-spacing: 0.15em;
      color: var(--flora-line);
      padding: 0 0.38rem 0 0.22rem;
      font-weight: 700;
      text-transform: uppercase;
    }
    .flora-qbtn {
      display: inline-flex;
      align-items: center;
      gap: 0.28rem;
      padding: 0.3rem 0.68rem;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 600;
      text-decoration: none;
      cursor: pointer;
      border: 1px solid var(--border);
      background: rgba(255, 255, 255, 0.05);
      color: var(--flora-hud-fg);
      transition: all 0.2s ease;
      white-space: nowrap;
    }
    .flora-qbtn:hover {
      border-color: var(--primary);
      background: var(--primary);
      color: var(--flora-btn-fg);
      transform: translateY(-1px);
      box-shadow: 0 4px 18px rgba(0, 0, 0, 0.3);
    }
    .flora-qbtn.q-primary {
      background: var(--primary);
      border-color: var(--primary);
      color: var(--flora-btn-fg);
    }
    .flora-qbtn.q-primary:hover {
      filter: brightness(1.08);
    }

    .flora-scroll-cue {
      pointer-events: auto;
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.46rem 1.04rem;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
      letter-spacing: 0.06em;
      cursor: pointer;
      color: var(--flora-hud-fg);
      background: var(--flora-glass-pill);
      border: 1px solid var(--border);
      backdrop-filter: blur(14px) saturate(145%);
      -webkit-backdrop-filter: blur(14px) saturate(145%);
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.38);
      transition: all 0.24s cubic-bezier(0.22, 1, 0.36, 1);
    }
    .flora-scroll-cue:hover {
      border-color: var(--flora-line);
      transform: translateY(-2px);
      box-shadow: 0 16px 40px rgba(0, 0, 0, 0.48);
    }
    .flora-scroll-arrow {
      display: inline-block;
      color: var(--flora-line);
      animation: floraFloatCue 1.8s ease-in-out infinite;
    }
    @keyframes floraFloatCue {
      0%, 100% { transform: translateY(-1px); }
      50% { transform: translateY(3px); }
    }

    .flora-gesture-hint {
      position: fixed;
      left: 50%;
      bottom: 4.15rem;
      transform: translateX(-50%);
      z-index: 36;
      pointer-events: none;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.64rem;
      letter-spacing: 0.16em;
      color: var(--flora-hud-sub);
      opacity: 0.62;
      white-space: nowrap;
      text-shadow: 0 2px 12px rgba(0, 0, 0, 0.65);
      transition: opacity 0.6s ease;
    }
    .flora-gesture-hint.faded {
      opacity: 0;
    }

    /* 第二屏：穿花而过的悬浮超透折射水晶控制台 */
    html[data-theme="flora"] .container {
      position: relative;
      z-index: 3;
      max-width: 1120px;
      margin: 0 auto;
      padding: 2.2rem 1.25rem 7.5rem;
      transition: opacity 0.42s cubic-bezier(0.22, 1, 0.36, 1), transform 0.42s cubic-bezier(0.22, 1, 0.36, 1);
    }
    html[data-theme="flora"].flora-zen-active .container {
      opacity: 0;
      transform: translateY(20px) scale(0.985);
      pointer-events: none;
    }
    html[data-theme="flora"] .flora-console-topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 0.6rem;
      margin-bottom: 1.35rem;
      padding-bottom: 0.75rem;
      border-bottom: 1px solid var(--border);
    }
    .flora-back-hero-btn {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      padding: 0.32rem 0.86rem;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
      cursor: pointer;
      background: var(--flora-glass-pill);
      color: var(--flora-hud-fg);
      border: 1px solid var(--border);
      backdrop-filter: blur(12px);
      transition: all 0.2s ease;
    }
    .flora-back-hero-btn:hover {
      border-color: var(--primary);
      color: var(--primary);
      transform: translateY(-1px);
    }
    .flora-console-hint {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.71rem;
      letter-spacing: 0.12em;
      color: var(--flora-hud-sub);
    }

    /* 6 大视觉维度色彩与超透折射水晶变量矩阵 */
    html[data-theme="flora"][data-flora-dim="prism"],
    html[data-theme="flora"]:not([data-flora-dim]) {
      --bg: #02030a;
      --card-bg: rgba(9, 12, 28, 0.36);
      --flora-glass-pill: rgba(7, 10, 24, 0.54);
      --border: rgba(232, 121, 249, 0.32);
      --text: #f8fafc;
      --text-muted: #e9d5ff;
      --primary: #f0abfc;
      --primary-hover: #e879f9;
      --flora-line: #38bdf8;
      --flora-hud-fg: #f8fafc;
      --flora-hud-sub: rgba(243, 232, 255, 0.82);
      --flora-btn-fg: #080a14;
    }
    html[data-theme="flora"][data-flora-dim="celadon"] {
      --bg: #efeae0;
      --card-bg: rgba(252, 250, 245, 0.56);
      --flora-glass-pill: rgba(252, 250, 245, 0.76);
      --border: rgba(74, 118, 108, 0.28);
      --text: #16211f;
      --text-muted: #4b615c;
      --primary: #35685f;
      --primary-hover: #27524a;
      --flora-line: #b08536;
      --flora-hud-fg: #16211f;
      --flora-hud-sub: rgba(22, 33, 31, 0.74);
      --flora-btn-fg: #f8fafc;
    }
    html[data-theme="flora"][data-flora-dim="mercury"] {
      --bg: #010205;
      --card-bg: rgba(12, 16, 24, 0.38);
      --flora-glass-pill: rgba(8, 11, 18, 0.58);
      --border: rgba(226, 232, 240, 0.28);
      --text: #f8fafc;
      --text-muted: #cbd5e1;
      --primary: #f8fafc;
      --primary-hover: #cbd5e1;
      --flora-line: #93c5fd;
      --flora-hud-fg: #f8fafc;
      --flora-hud-sub: rgba(226, 232, 240, 0.8);
      --flora-btn-fg: #05070b;
    }
    html[data-theme="flora"][data-flora-dim="telemetry"] {
      --bg: #010408;
      --card-bg: rgba(3, 15, 26, 0.36);
      --flora-glass-pill: rgba(2, 11, 20, 0.58);
      --border: rgba(34, 211, 238, 0.36);
      --text: #ecfeff;
      --text-muted: #67e8f9;
      --primary: #22d3ee;
      --primary-hover: #06b6d4;
      --flora-line: #38bdf8;
      --flora-hud-fg: #ecfeff;
      --flora-hud-sub: rgba(165, 243, 252, 0.82);
      --flora-btn-fg: #02131b;
    }
    html[data-theme="flora"][data-flora-dim="magma"] {
      --bg: #040101;
      --card-bg: rgba(20, 8, 6, 0.40);
      --flora-glass-pill: rgba(15, 6, 4, 0.6);
      --border: rgba(251, 146, 60, 0.36);
      --text: #fff7ed;
      --text-muted: #fdba74;
      --primary: #fb923c;
      --primary-hover: #f97316;
      --flora-line: #facc15;
      --flora-hud-fg: #fff7ed;
      --flora-hud-sub: rgba(254, 215, 170, 0.82);
      --flora-btn-fg: #180704;
    }
    html[data-theme="flora"][data-flora-dim="chimera"] {
      --bg: #020207;
      --card-bg: rgba(12, 12, 24, 0.36);
      --flora-glass-pill: rgba(9, 10, 20, 0.58);
      --border: rgba(251, 191, 36, 0.34);
      --text: #f8fafc;
      --text-muted: #e2e8f0;
      --primary: #fbbf24;
      --primary-hover: #f59e0b;
      --flora-line: #38bdf8;
      --flora-hud-fg: #f8fafc;
      --flora-hud-sub: rgba(226, 232, 240, 0.82);
      --flora-btn-fg: #0d1017;
    }

    html[data-theme="flora"] .info-panel,
    html[data-theme="flora"] .sub-box,
    html[data-theme="flora"] .topo-card,
    html[data-theme="flora"] .card {
      backdrop-filter: blur(8px) saturate(155%);
      -webkit-backdrop-filter: blur(8px) saturate(155%);
      box-shadow: 0 18px 44px rgba(0, 0, 0, 0.28), inset 0 1px 0 rgba(255, 255, 255, 0.14);
      transition: background 0.45s ease, border-color 0.45s ease, transform 0.24s ease;
    }
    html[data-theme="flora"] .card:hover {
      transform: translateY(-3px);
      border-color: var(--primary);
    }
    html[data-theme="flora"] .btn {
      color: var(--flora-btn-fg);
    }
    html[data-theme="flora"] .btn-ghost {
      color: var(--text);
    }
    html[data-theme="flora"] .btn-outline {
      color: var(--primary);
    }
    html[data-theme="flora"] .header h1 {
      font-family: Georgia, "Noto Serif SC", "Songti SC", "Times New Roman", serif;
      letter-spacing: 0.04em;
    }
    html[data-theme="flora"] .theme-switch-pill {
      background: var(--flora-glass-pill);
      border-color: var(--primary);
      color: var(--text);
      backdrop-filter: blur(12px);
    }

    /* 01 // CELADON 青瓷水墨浅色宣纸高对比适配 */
    html[data-theme="flora"][data-flora-dim="celadon"] .info-panel,
    html[data-theme="flora"][data-flora-dim="celadon"] .sub-box,
    html[data-theme="flora"][data-flora-dim="celadon"] .topo-card,
    html[data-theme="flora"][data-flora-dim="celadon"] .card {
      box-shadow: 0 12px 32px rgba(40, 62, 56, 0.09), inset 0 1px 0 rgba(255, 255, 255, 0.88);
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .header h1,
    html[data-theme="flora"][data-flora-dim="celadon"] .info-panel-title,
    html[data-theme="flora"][data-flora-dim="celadon"] .sub-info h3,
    html[data-theme="flora"][data-flora-dim="celadon"] .section-title,
    html[data-theme="flora"][data-flora-dim="celadon"] .topo-title,
    html[data-theme="flora"][data-flora-dim="celadon"] .qr-head h4,
    html[data-theme="flora"][data-flora-dim="celadon"] .field .val {
      color: #16211f !important;
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .notice-body,
    html[data-theme="flora"][data-flora-dim="celadon"] .changelog-text,
    html[data-theme="flora"][data-flora-dim="celadon"] .fb-mini-text,
    html[data-theme="flora"][data-flora-dim="celadon"] .fb-modal-text {
      color: #283835 !important;
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .user-pill,
    html[data-theme="flora"][data-flora-dim="celadon"] .badge-sub {
      background: rgba(53, 104, 95, 0.14);
      color: #1d4740;
      border: 1px solid rgba(53, 104, 95, 0.28);
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .theme-switch-pill,
    html[data-theme="flora"][data-flora-dim="celadon"] .flora-quick-strip,
    html[data-theme="flora"][data-flora-dim="celadon"] .flora-scroll-cue {
      box-shadow: 0 8px 24px rgba(40, 62, 56, 0.1);
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .flora-gesture-hint {
      text-shadow: none;
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .fb-mini-item,
    html[data-theme="flora"][data-flora-dim="celadon"] .fb-modal-item,
    html[data-theme="flora"][data-flora-dim="celadon"] .fb-select,
    html[data-theme="flora"][data-flora-dim="celadon"] .fb-textarea,
    html[data-theme="flora"][data-flora-dim="celadon"] .topo-badge,
    html[data-theme="flora"][data-flora-dim="celadon"] .btn-ghost,
    html[data-theme="flora"][data-flora-dim="celadon"] .qr-tab {
      background: rgba(244, 240, 233, 0.86);
      color: #20302d;
      border-color: rgba(74, 118, 108, 0.3);
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .tag-plat,
    html[data-theme="flora"][data-flora-dim="celadon"] .log-tag-def,
    html[data-theme="flora"][data-flora-dim="celadon"] .fb-cat-other,
    html[data-theme="flora"][data-flora-dim="celadon"] .fb-plat-tag {
      background: rgba(53, 104, 95, 0.12);
      color: #2b4540;
      border-color: rgba(53, 104, 95, 0.25);
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .topo-canvas-wrapper {
      background: radial-gradient(circle at 50% 50%, rgba(251, 249, 244, 0.82) 0%, rgba(231, 225, 213, 0.88) 100%);
      border-color: rgba(74, 118, 108, 0.32);
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .topo-tooltip {
      background: rgba(252, 250, 246, 0.96);
      color: #16211f;
      border-color: #4e8075;
      box-shadow: 0 10px 25px rgba(30, 45, 42, 0.16);
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .tt-row span {
      color: #16211f;
    }

    html[data-theme="flora"][data-flora-dim="prism"] .topo-canvas-wrapper {
      background: radial-gradient(circle at 50% 50%, rgba(46, 26, 78, 0.40) 0%, rgba(7, 10, 22, 0.72) 100%);
    }
    html[data-theme="flora"][data-flora-dim="mercury"] .topo-canvas-wrapper {
      background: radial-gradient(circle at 50% 50%, rgba(36, 44, 58, 0.40) 0%, rgba(7, 9, 13, 0.74) 100%);
    }
    html[data-theme="flora"][data-flora-dim="telemetry"] .topo-canvas-wrapper {
      background: radial-gradient(circle at 50% 50%, rgba(8, 51, 68, 0.40) 0%, rgba(3, 8, 13, 0.76) 100%);
    }
    html[data-theme="flora"][data-flora-dim="magma"] .topo-canvas-wrapper {
      background: radial-gradient(circle at 50% 50%, rgba(67, 20, 7, 0.40) 0%, rgba(9, 5, 5, 0.76) 100%);
    }
    html[data-theme="flora"][data-flora-dim="chimera"] .topo-canvas-wrapper {
      background: radial-gradient(circle at 50% 50%, rgba(30, 27, 60, 0.40) 0%, rgba(7, 7, 12, 0.74) 100%);
    }

    /* 巨幕美术馆四周光学导览 HUD */
    html[data-theme="flora"] .flora-hud-layer {
      display: block;
      position: fixed;
      inset: 0;
      z-index: 35;
      pointer-events: none;
    }
    .flora-reticle {
      position: absolute;
      width: 28px;
      height: 28px;
      opacity: 0.26;
      border-color: var(--flora-hud-fg);
      border-style: solid;
      border-width: 0;
    }
    .flora-reticle.tl { top: 20px; left: 20px; border-top-width: 1px; border-left-width: 1px; }
    .flora-reticle.tr { top: 20px; right: 20px; border-top-width: 1px; border-right-width: 1px; }
    .flora-reticle.bl { bottom: 20px; left: 20px; border-bottom-width: 1px; border-left-width: 1px; }
    .flora-reticle.br { bottom: 20px; right: 20px; border-bottom-width: 1px; border-right-width: 1px; }

    .flora-top-left {
      position: absolute;
      top: 26px;
      left: 36px;
      display: flex;
      flex-direction: column;
      align-items: flex-start;
      gap: 0.52rem;
    }
    .flora-brand-mark {
      font-family: Georgia, "Times New Roman", serif;
      font-size: 1rem;
      font-weight: 700;
      letter-spacing: 0.32em;
      color: var(--flora-hud-fg);
      opacity: 0.92;
      white-space: nowrap;
      text-transform: uppercase;
    }
    .flora-brand-sub {
      display: inline-flex;
      align-items: center;
      gap: 0.48rem;
      pointer-events: auto;
    }
    .flora-id-tag {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.68rem;
      letter-spacing: 0.08em;
      color: var(--flora-hud-sub);
      padding: 0.18rem 0.56rem;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--flora-glass-pill);
      backdrop-filter: blur(10px);
    }
    .flora-hud-classic-btn {
      font-size: 0.71rem;
      font-weight: 600;
      padding: 0.18rem 0.64rem;
      border-radius: 999px;
      cursor: pointer;
      color: var(--flora-hud-fg);
      background: var(--flora-glass-pill);
      border: 1px solid var(--border);
      backdrop-filter: blur(10px);
      transition: all 0.2s ease;
    }
    .flora-hud-classic-btn:hover {
      border-color: var(--primary);
      color: var(--primary);
    }

    .flora-wall-label {
      position: absolute;
      top: 24px;
      right: 36px;
      text-align: right;
      padding-right: 16px;
      border-right: 2px solid var(--flora-line);
      color: var(--flora-hud-fg);
      transition: border-color 0.45s ease;
    }
    .flora-wall-watermark {
      position: absolute;
      top: -28px;
      right: 12px;
      font-family: Georgia, "Times New Roman", serif;
      font-size: 8.2rem;
      font-weight: 700;
      line-height: 1;
      color: var(--flora-hud-fg);
      opacity: 0.09;
      pointer-events: none;
      user-select: none;
    }
    .flora-wall-code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.76rem;
      letter-spacing: 0.22em;
      color: var(--flora-line);
      font-weight: 700;
    }
    .flora-wall-title {
      font-family: Georgia, "Noto Serif SC", "Songti SC", serif;
      font-size: 1.72rem;
      font-weight: 700;
      letter-spacing: 0.14em;
      margin: 0.16rem 0 0.2rem;
    }
    .flora-wall-desc {
      font-size: 0.8rem;
      color: var(--flora-hud-sub);
      letter-spacing: 0.05em;
    }
    .flora-wall-telemetry {
      margin-top: 0.3rem;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.67rem;
      letter-spacing: 0.1em;
      color: var(--flora-hud-sub);
      opacity: 0.86;
    }
    .flora-morph-toast {
      margin-top: 0.34rem;
      display: inline-block;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.68rem;
      letter-spacing: 0.12em;
      padding: 0.15rem 0.56rem;
      border-radius: 4px;
      border: 1px solid var(--flora-line);
      background: var(--flora-glass-pill);
      color: var(--flora-line);
      opacity: 0;
      transform: translateY(-4px);
      transition: opacity 0.26s ease, transform 0.26s ease;
    }
    .flora-morph-toast.show {
      opacity: 0.98;
      transform: translateY(0);
    }

    /* 底部悬浮磨砂控制台 Dock */
    html[data-theme="flora"] .flora-dock {
      display: flex;
      align-items: center;
      gap: 0.34rem;
      position: fixed;
      bottom: 1.05rem;
      left: 50%;
      transform: translateX(-50%);
      z-index: 95;
      max-width: calc(100vw - 1.2rem);
      overflow-x: auto;
      scrollbar-width: none;
      padding: 0.44rem 0.64rem;
      border-radius: 999px;
      background: rgba(6, 8, 18, 0.72);
      border: 1px solid var(--border);
      backdrop-filter: blur(18px) saturate(160%);
      -webkit-backdrop-filter: blur(18px) saturate(160%);
      box-shadow: 0 18px 48px rgba(0, 0, 0, 0.62), inset 0 1px 0 rgba(255, 255, 255, 0.15);
    }
    html[data-theme="flora"] .flora-dock::-webkit-scrollbar {
      display: none;
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .flora-dock {
      background: rgba(251, 249, 243, 0.85);
      box-shadow: 0 12px 32px rgba(35, 55, 50, 0.14), inset 0 1px 0 rgba(255, 255, 255, 0.92);
    }
    .flora-dock-btn {
      background: transparent;
      border: 1px solid transparent;
      color: var(--flora-hud-sub);
      padding: 0.32rem 0.64rem;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
      display: inline-flex;
      align-items: center;
      gap: 0.26rem;
      transition: all 0.18s ease;
      flex-shrink: 0;
    }
    .flora-dock-btn:hover {
      color: var(--flora-hud-fg);
      background: rgba(148, 163, 184, 0.16);
    }
    .flora-dock-btn.active {
      color: var(--flora-btn-fg);
      background: var(--primary);
      border-color: var(--primary);
      box-shadow: 0 0 22px rgba(232, 121, 249, 0.45);
    }
    html[data-theme="flora"][data-flora-dim="celadon"] .flora-dock-btn.active {
      box-shadow: 0 2px 10px rgba(53, 104, 95, 0.26);
    }
    .flora-dock-num {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.66rem;
      opacity: 0.78;
    }
    .flora-dock-sep {
      width: 1px;
      height: 16px;
      background: var(--border);
      margin: 0 0.14rem;
      flex-shrink: 0;
    }
    .flora-dock-btn.sound-on {
      color: var(--primary);
      border-color: var(--border);
    }
    .flora-dock-btn.zen-on {
      color: var(--flora-btn-fg);
      background: var(--flora-line);
      border-color: var(--flora-line);
    }

    @media (max-width: 820px) {
      html[data-theme="flora"] .flora-hero-screen {
        padding: 1rem 1rem 5.4rem;
      }
      .flora-top-left {
        top: 16px;
        left: 16px;
      }
      .flora-wall-label {
        top: 16px;
        right: 16px;
        padding-right: 10px;
      }
      .flora-wall-watermark {
        font-size: 4.8rem;
        top: -12px;
      }
      .flora-wall-title {
        font-size: 1.22rem;
      }
      .flora-wall-desc,
      .flora-gesture-hint {
        display: none;
      }
    }
  `;
}

function buildFloraThemeCss() {
  return buildFloraBaseCss() + buildFloraAssetCss();
}

function buildFloraHudHtml(initialPref, telemetryMeta = {}) {
  const curDimKey = initialPref?.dim || "prism";
  const curMeta = FLORA_DIM_META.find(d => d.key === curDimKey) || FLORA_DIM_META[3];
  const nodeCount = Number(telemetryMeta.nodeCount || 0);
  const hopPorts = Number(telemetryMeta.totalHopPorts || 0);
  const identity = String(telemetryMeta.identity || "专属授权");
  const singboxDeepLink = String(telemetryMeta.singboxDeepLink || "#");
  const singboxUrl = String(telemetryMeta.singboxUrl || "");
  const clashDeepLink = String(telemetryMeta.clashDeepLink || "#");
  const shadowrocketDeepLink = String(telemetryMeta.shadowrocketDeepLink || "#");
  const rawSubUrl = String(telemetryMeta.rawSubUrl || "");
  const soundOn = Boolean(initialPref?.sound);

  const dimBtnsHtml = FLORA_DIM_META.map(d => {
    const isAct = d.key === curMeta.key;
    return `<button type="button" class="flora-dock-btn flora-dim-btn${isAct ? " active" : ""}" data-flora-dim-btn="${escapeHtml(d.key)}" onclick="window.PortalFlora && window.PortalFlora.setDimension('${escapeHtml(d.key)}')" title="${escapeHtml(d.code + ' · ' + d.name)}"><span class="flora-dock-num">${escapeHtml(d.num)}</span><span>${escapeHtml(d.short)}</span></button>`;
  }).join("");

  return `
  <div class="flora-stage" id="floraStage" aria-hidden="true">
    <canvas id="floraBgCanvas"></canvas>
  </div>

  <div class="flora-kinetic-backdrop" aria-hidden="true">
    <div class="flora-kinetic-word" id="floraKineticWord">${escapeHtml(curMeta.en)}</div>
  </div>

  <div class="flora-hud-layer" aria-hidden="true">
    <div class="flora-reticle tl"></div>
    <div class="flora-reticle tr"></div>
    <div class="flora-reticle bl"></div>
    <div class="flora-reticle br"></div>
    <div class="flora-top-left">
      <div class="flora-brand-mark">FLORA // GATEWAY</div>
      <div class="flora-brand-sub">
        <span class="flora-id-tag">● ${escapeHtml(identity)}</span>
        <button type="button" class="flora-hud-classic-btn" onclick="window.PortalFlora && window.PortalFlora.setTheme('classic')" title="切回经典清爽原版界面">↩ 经典原版</button>
      </div>
    </div>
    <div class="flora-wall-label">
      <div class="flora-wall-watermark" id="floraWallNum">${escapeHtml(curMeta.num)}</div>
      <div class="flora-wall-code" id="floraWallCode">${escapeHtml(curMeta.code)}</div>
      <div class="flora-wall-title" id="floraWallTitle">${escapeHtml(curMeta.name)}</div>
      <div class="flora-wall-desc" id="floraWallDesc">${escapeHtml(curMeta.poetic)}</div>
      <div class="flora-wall-telemetry" id="floraWallTelemetry">88 HI-RES PETALS · TRUE HDR · NDS ${nodeCount} · HOP ${hopPorts}</div>
      <div class="flora-morph-toast" id="floraMorphToast">MORPH // OMEGA-NOVA</div>
    </div>
  </div>

  <section class="flora-hero-screen" id="floraHeroScreen" aria-label="千面之花创世神殿主舞台">
    <div class="flora-gesture-hint" id="floraGestureHint">HOLD TO CHARGE SINGULARITY · RELEASE TO DETONATE · DRAG 360° · DOUBLE CLICK HYPER-NOVA</div>
    <div class="flora-hero-footer">
      <div class="flora-quick-strip">
        <span class="flora-quick-tag">QUICK SUB</span>
        <a class="flora-qbtn q-primary" href="${escapeHtml(singboxDeepLink)}">⚡ Sing-box 导入</a>
        <button type="button" class="flora-qbtn" data-copy="${escapeHtml(singboxUrl)}" onclick="copyText(this.dataset.copy, this)">复制主力源</button>
        <a class="flora-qbtn" href="${escapeHtml(clashDeepLink)}">Clash 导入</a>
        <a class="flora-qbtn" href="${escapeHtml(shadowrocketDeepLink)}">小火箭</a>
        <button type="button" class="flora-qbtn" data-qr-title="Sing-box 官方配置" data-qr-url="${escapeHtml(singboxUrl)}" data-qr-deep="${escapeHtml(singboxDeepLink)}" onclick="openQrModal(this)">扫码</button>
        <button type="button" class="flora-qbtn" data-copy="${escapeHtml(rawSubUrl)}" onclick="copyText(this.dataset.copy, this)">通用链接</button>
      </div>
      <button type="button" class="flora-scroll-cue" onclick="window.PortalFlora && window.PortalFlora.scrollToConsole()">
        <span>展开完整网关矩阵 (${nodeCount} 节点 / 实时拓扑)</span>
        <span class="flora-scroll-arrow">↓</span>
      </button>
    </div>
  </section>

  <div class="flora-dock" id="floraDock" role="toolbar" aria-label="千面之花视觉维度控制台">
    ${dimBtnsHtml}
    <span class="flora-dock-sep"></span>
    <button type="button" class="flora-dock-btn" id="floraShuffleBtn" onclick="window.PortalFlora && window.PortalFlora.triggerShuffle()" title="引爆全屏奇点重铸 (快捷键 R / 长按巨幕蓄力)">⚡ 超新星</button>
    <button type="button" class="flora-dock-btn" onclick="window.PortalFlora && window.PortalFlora.zoomStep(0.14)" title="拉远镜头总览全景">－</button>
    <button type="button" class="flora-dock-btn" onclick="window.PortalFlora && window.PortalFlora.zoomStep(-0.14)" title="推近镜头微距观花">＋</button>
    <button type="button" class="flora-dock-btn${soundOn ? " sound-on" : ""}" id="floraSoundBtn" onclick="window.PortalFlora && window.PortalFlora.toggleSound()" title="开启/静音持续宇宙环境声景与 28Hz IMAX 超低音轰鸣 (快捷键 M)">♪ <span id="floraSoundLabel">${soundOn ? "声景开" : "静音"}</span></button>
    <button type="button" class="flora-dock-btn" id="floraZenBtn" onclick="window.PortalFlora && window.PortalFlora.toggleZen()" title="隐去全部悬浮栏进入 100% 纯净神殿模式，支持滚轮钻入圣晶核 (快捷键 H)">◎ <span id="floraZenLabel">赏花</span></button>
    <button type="button" class="flora-dock-btn" onclick="window.PortalFlora && window.PortalFlora.scrollToConsole()" title="平滑滚动至下方完整网关控制台">↓ 矩阵</button>
    <span class="flora-dock-sep"></span>
    <button type="button" class="flora-dock-btn" onclick="window.PortalFlora && window.PortalFlora.setTheme('classic')" title="切回经典清爽原版并自动保存">↩ 原版</button>
  </div>`;
}

function buildFloraRuntimeScript(initialPref = null) {
  const bootFallbackExpr = initialPref
    ? safeJsonForScript(initialPref)
    : '{ theme: "classic", dim: "prism", sound: false }';
  return `
    // --- FLORA // MORPH v4.1 OMEGA HYPER-CATHEDRAL ---
    // 2.22x 线性真 HDR 帧缓冲 · 88 瓣高细分圣莲 · 涟漪圣湖 · 23,388 顶点星座点云 · 5,400 涡流星河 · 长按蓄力震屏超新星
    (function initFloraMorphSystem() {
      var DIMS = ${safeJsonForScript(FLORA_DIM_META)};
      var DIM_MAP = {};
      var DIM_INDEX = { celadon: 0, mercury: 1, telemetry: 2, prism: 3, magma: 4, chimera: 5 };
      for (var di = 0; di < DIMS.length; di++) DIM_MAP[DIMS[di].key] = DIMS[di];

      var PALETTES = {
        classic: {
          isLight: false,
          topoGrid: "rgba(30, 41, 59, 0.45)",
          topoLandFill: "rgba(30, 41, 59, 0.55)",
          topoLandStroke: "rgba(51, 65, 85, 0.5)",
          topoLabel: "#cbd5e1",
          topoLabelHover: "#ffffff",
          topoShadow: "#000000",
          linkTint: null
        },
        celadon: {
          isLight: true,
          bgTop: "#F6F2E9",
          bgBot: "#E2DBD0",
          halo: "rgba(104, 156, 145, 0.32)",
          petalBase: [96, 150, 140],
          petalTip: [218, 232, 224],
          petalRim: [36, 76, 68],
          vein: "rgba(198, 160, 86, 0.82)",
          stem: "#4e7a70",
          stamen: "#c99b49",
          particle: "rgba(68, 102, 94, 0.42)",
          droneRoot: 146.83,
          scale: [293.66, 329.63, 392.00, 440.00, 523.25, 659.25],
          topoGrid: "rgba(78, 128, 117, 0.18)",
          topoLandFill: "rgba(138, 172, 163, 0.24)",
          topoLandStroke: "rgba(78, 128, 117, 0.42)",
          topoLabel: "#263b37",
          topoLabelHover: "#0f1a18",
          topoShadow: "rgba(255, 255, 255, 0.88)",
          linkTint: "#35685f"
        },
        mercury: {
          isLight: false,
          bgTop: "#010205",
          bgBot: "#090e16",
          halo: "rgba(226, 232, 240, 0.28)",
          petalBase: [86, 102, 124],
          petalTip: [242, 247, 255],
          petalRim: [255, 255, 255],
          vein: "rgba(255, 255, 255, 0.65)",
          stem: "#64748b",
          stamen: "#f8fafc",
          particle: "rgba(226, 232, 240, 0.78)",
          droneRoot: 110.00,
          scale: [220.00, 233.08, 261.63, 293.66, 329.63, 392.00],
          topoGrid: "rgba(148, 163, 184, 0.16)",
          topoLandFill: "rgba(51, 65, 85, 0.36)",
          topoLandStroke: "rgba(203, 213, 225, 0.38)",
          topoLabel: "#cbd5e1",
          topoLabelHover: "#ffffff",
          topoShadow: "#000000",
          linkTint: "#e2e8f0"
        },
        telemetry: {
          isLight: false,
          bgTop: "#010307",
          bgBot: "#031320",
          halo: "rgba(34, 211, 238, 0.32)",
          petalBase: [6, 52, 74],
          petalTip: [34, 211, 238],
          petalRim: [165, 243, 252],
          vein: "rgba(56, 189, 248, 0.92)",
          stem: "#0891b2",
          stamen: "#67e8f9",
          particle: "rgba(56, 189, 248, 0.85)",
          wireframe: true,
          droneRoot: 130.81,
          scale: [261.63, 293.66, 311.13, 349.23, 392.00, 523.25],
          topoGrid: "rgba(34, 211, 238, 0.2)",
          topoLandFill: "rgba(8, 51, 68, 0.42)",
          topoLandStroke: "rgba(34, 211, 238, 0.45)",
          topoLabel: "#a5f3fc",
          topoLabelHover: "#ffffff",
          topoShadow: "#000000",
          linkTint: "#22d3ee"
        },
        prism: {
          isLight: false,
          bgTop: "#02030a",
          bgBot: "#0d1028",
          halo: "rgba(232, 121, 249, 0.36)",
          petalBase: [72, 54, 196],
          petalTip: [244, 114, 252],
          petalRim: [56, 189, 248],
          vein: "rgba(244, 114, 182, 0.78)",
          stem: "#6366f1",
          stamen: "#fde047",
          particle: "rgba(232, 121, 249, 0.82)",
          iridescent: true,
          droneRoot: 146.83,
          scale: [293.66, 329.63, 369.99, 415.30, 440.00, 587.33],
          topoGrid: "rgba(192, 132, 252, 0.2)",
          topoLandFill: "rgba(49, 32, 86, 0.38)",
          topoLandStroke: "rgba(216, 180, 254, 0.42)",
          topoLabel: "#e9d5ff",
          topoLabelHover: "#ffffff",
          topoShadow: "#000000",
          linkTint: "#f0abfc"
        },
        magma: {
          isLight: false,
          bgTop: "#030101",
          bgBot: "#150603",
          halo: "rgba(249, 115, 22, 0.38)",
          petalBase: [22, 16, 15],
          petalTip: [68, 34, 24],
          petalRim: [251, 146, 60],
          vein: "rgba(253, 186, 116, 0.96)",
          stem: "#44403c",
          stamen: "#fef08a",
          particle: "rgba(251, 146, 60, 0.92)",
          ember: true,
          droneRoot: 92.50,
          scale: [185.00, 196.00, 220.00, 246.94, 277.18, 329.63],
          topoGrid: "rgba(249, 115, 22, 0.18)",
          topoLandFill: "rgba(67, 24, 12, 0.42)",
          topoLandStroke: "rgba(251, 146, 60, 0.42)",
          topoLabel: "#fed7aa",
          topoLabelHover: "#ffffff",
          topoShadow: "#000000",
          linkTint: "#fb923c"
        },
        chimera: {
          isLight: false,
          bgTop: "#020207",
          bgBot: "#0c0e20",
          halo: "rgba(56, 189, 248, 0.32)",
          petalBase: [96, 105, 168],
          petalTip: [251, 191, 36],
          petalRim: [56, 189, 248],
          vein: "rgba(251, 191, 36, 0.82)",
          stem: "#475569",
          stamen: "#fde047",
          particle: "rgba(251, 191, 36, 0.82)",
          chimera: true,
          droneRoot: 138.59,
          scale: [293.66, 329.63, 369.99, 392.00, 440.00, 587.33],
          topoGrid: "rgba(251, 191, 36, 0.16)",
          topoLandFill: "rgba(30, 41, 59, 0.44)",
          topoLandStroke: "rgba(56, 189, 248, 0.38)",
          topoLabel: "#e2e8f0",
          topoLabelHover: "#ffffff",
          topoShadow: "#000000",
          linkTint: null
        }
      };

      var MORPH_MODES = [
        { id: "singularity", code: 0, label: "01 // OMEGA HYPER-NOVA · 奇点创世超新星" },
        { id: "orbital", code: 1, label: "02 // GALACTIC MAELSTROM · 银河星璇大风暴" },
        { id: "laser_print", code: 2, label: "03 // AXIS-MUNDI LASER · 通天圣光量子重铸" },
        { id: "lotus_bloom", code: 3, label: "04 // CATHEDRAL GENESIS · 百廿八瓣天穹怒放" },
        { id: "cascade", code: 4, label: "05 // CONSTELLATION SHATTER · 两万星钻时空逆流" }
      ];
      var morphBag = [];
      var lastMorphId = "";
      function nextMorphMode() {
        if (morphBag.length === 0) {
          morphBag = MORPH_MODES.slice();
          for (var i = morphBag.length - 1; i > 0; i--) {
            var j = Math.floor(Math.random() * (i + 1));
            var tmp = morphBag[i];
            morphBag[i] = morphBag[j];
            morphBag[j] = tmp;
          }
          if (morphBag[0].id === lastMorphId && morphBag.length > 1) {
            var t2 = morphBag[0];
            morphBag[0] = morphBag[1];
            morphBag[1] = t2;
          }
        }
        var picked = morphBag.shift();
        lastMorphId = picked.id;
        return picked;
      }

      var SSR_PREF = (window.__PORTAL_FLORA_BOOT__ && typeof window.__PORTAL_FLORA_BOOT__ === "object")
        ? window.__PORTAL_FLORA_BOOT__
        : ${bootFallbackExpr};
      var state = {
        theme: SSR_PREF.theme === "flora" ? "flora" : "classic",
        dim: DIM_MAP[SSR_PREF.dim] ? SSR_PREF.dim : "prism",
        sound: Boolean(SSR_PREF.sound),
        zen: false,
        pausedOrbit: false
      };

      // --- 影院级原生 Web Audio 声景引擎（持续宇宙音垫 + 蓄力涡轮升频 + 28Hz IMAX 冲击波超低音） ---
      var audioCtx = null;
      var masterGain = null;
      var delayBus = null;
      var droneNodes = null;
      var audioSuspendTimer = null;

      function ensureAudio() {
        if (!state.sound || document.hidden) return null;
        var AC = window.AudioContext || window.webkitAudioContext;
        if (!AC) return null;
        if (audioSuspendTimer) {
          clearTimeout(audioSuspendTimer);
          audioSuspendTimer = null;
        }
        if (!audioCtx) {
          try {
            audioCtx = new AC();
            masterGain = audioCtx.createGain();
            masterGain.gain.value = 0.32;
            var lpf = audioCtx.createBiquadFilter();
            lpf.type = "lowpass";
            lpf.frequency.value = 9800;
            delayBus = audioCtx.createDelay(1.0);
            delayBus.delayTime.value = 0.32;
            var fb = audioCtx.createGain();
            fb.gain.value = 0.40;
            var dlFilter = audioCtx.createBiquadFilter();
            dlFilter.type = "lowpass";
            dlFilter.frequency.value = 2900;
            delayBus.connect(dlFilter);
            dlFilter.connect(fb);
            fb.connect(delayBus);
            delayBus.connect(lpf);
            lpf.connect(masterGain);
            masterGain.connect(audioCtx.destination);
          } catch (e) {
            audioCtx = null;
          }
        }
        if (audioCtx && audioCtx.state === "suspended") {
          audioCtx.resume().catch(function() {});
        }
        return audioCtx;
      }

      function safeExpRamp(param, targetVal, endTime, now) {
        var cur = Math.max(0.0001, Number(param.value) || 0.0001);
        param.cancelScheduledValues(now);
        param.setValueAtTime(cur, now);
        param.exponentialRampToValueAtTime(Math.max(0.0001, targetVal), endTime);
      }

      function syncAmbientDrone() {
        var shouldPlay = state.theme === "flora" && state.sound && !document.hidden;
        if (!shouldPlay) {
          if (droneNodes && audioCtx) {
            try {
              var nowOff = audioCtx.currentTime;
              safeExpRamp(droneNodes.gain.gain, 0.0001, nowOff + 0.42, nowOff);
            } catch (e) {}
          }
          if (audioCtx && audioCtx.state === "running") {
            clearTimeout(audioSuspendTimer);
            audioSuspendTimer = setTimeout(function() {
              if (audioCtx && !(state.theme === "flora" && state.sound && !document.hidden)) {
                audioCtx.suspend().catch(function() {});
              }
            }, 480);
          }
          return;
        }
        var ac = ensureAudio();
        if (!ac || !masterGain) return;
        var pal = PALETTES[state.dim] || PALETTES.prism;
        var rootF = pal.droneRoot || 146.83;
        var now = ac.currentTime;

        if (!droneNodes) {
          try {
            var dGain = ac.createGain();
            dGain.gain.setValueAtTime(0.0001, now);
            var dFilter = ac.createBiquadFilter();
            dFilter.type = "lowpass";
            dFilter.frequency.setValueAtTime(520, now);

            var o1 = ac.createOscillator();
            var o2 = ac.createOscillator();
            var o3 = ac.createOscillator();
            o1.type = "sine";
            o2.type = "triangle";
            o3.type = "sine";
            o1.frequency.setValueAtTime(rootF, now);
            o2.frequency.setValueAtTime(rootF * 1.498, now);
            o3.frequency.setValueAtTime(rootF * 2.003, now);

            o1.connect(dFilter);
            o2.connect(dFilter);
            o3.connect(dFilter);
            dFilter.connect(dGain);
            dGain.connect(masterGain);
            o1.start(now);
            o2.start(now);
            o3.start(now);
            droneNodes = { o1: o1, o2: o2, o3: o3, filter: dFilter, gain: dGain };
          } catch (e) {
            droneNodes = null;
          }
        }

        if (droneNodes) {
          try {
            safeExpRamp(droneNodes.o1.frequency, rootF, now + 0.8, now);
            safeExpRamp(droneNodes.o2.frequency, rootF * 1.498, now + 0.8, now);
            safeExpRamp(droneNodes.o3.frequency, rootF * 2.003, now + 0.8, now);
            droneNodes.filter.frequency.cancelScheduledValues(now);
            droneNodes.filter.frequency.setValueAtTime(state.dim === "magma" ? 340 : 560, now);
            safeExpRamp(droneNodes.gain.gain, 0.068, now + 0.9, now);
          } catch (e) {}
        }
      }

      function modulateChargeAudio(cLevel) {
        if (!droneNodes || !audioCtx || !state.sound) return;
        try {
          var pal = PALETTES[state.dim] || PALETTES.prism;
          var rootF = (pal.droneRoot || 146.83) * (1.0 + cLevel * 0.65);
          droneNodes.o1.frequency.setValueAtTime(rootF, audioCtx.currentTime);
          droneNodes.filter.frequency.setValueAtTime(560 + cLevel * 1800, audioCtx.currentTime);
        } catch (e) {}
      }

      function playLeicaClick(pitchMul) {
        var ac = ensureAudio();
        if (!ac || !masterGain) return;
        var now = ac.currentTime;
        var osc = ac.createOscillator();
        var g = ac.createGain();
        osc.type = "triangle";
        var baseF = 1240 * (pitchMul || 1);
        osc.frequency.setValueAtTime(baseF, now);
        osc.frequency.exponentialRampToValueAtTime(190, now + 0.032);
        g.gain.setValueAtTime(0.17, now);
        g.gain.exponentialRampToValueAtTime(0.0008, now + 0.036);
        osc.connect(g);
        g.connect(masterGain);
        osc.start(now);
        osc.stop(now + 0.04);
      }

      function playPulseRippleChime() {
        var ac = ensureAudio();
        if (!ac || !masterGain) return;
        var pal = PALETTES[state.dim] || PALETTES.prism;
        var scale = pal.scale || PALETTES.prism.scale;
        var now = ac.currentTime;
        for (var i = 0; i < 2; i++) {
          var osc = ac.createOscillator();
          var g = ac.createGain();
          osc.type = "sine";
          osc.frequency.setValueAtTime(scale[(i * 3 + 1) % scale.length] * 2, now + i * 0.05);
          g.gain.setValueAtTime(0.0001, now + i * 0.05);
          g.gain.linearRampToValueAtTime(0.095, now + i * 0.05 + 0.012);
          g.gain.exponentialRampToValueAtTime(0.0008, now + i * 0.05 + 0.78);
          osc.connect(g);
          g.connect(masterGain);
          if (delayBus) g.connect(delayBus);
          osc.start(now + i * 0.05);
          osc.stop(now + i * 0.05 + 0.82);
        }
      }

      function playMorphChord(dimKey, morphId, powerBoost) {
        var ac = ensureAudio();
        if (!ac || !masterGain) return;
        var pal = PALETTES[dimKey] || PALETTES.prism;
        var scale = pal.scale || PALETTES.prism.scale;
        var now = ac.currentTime;
        var boost = powerBoost || 1.0;

        // 28Hz IMAX 创世超低频冲击 (Cinema Sub-Bass Drop)
        var sub = ac.createOscillator();
        var sg = ac.createGain();
        sub.type = "sine";
        var startSub = (morphId === "singularity" ? 156 : 112) * boost;
        sub.frequency.setValueAtTime(startSub, now + 0.012);
        sub.frequency.exponentialRampToValueAtTime(28, now + 1.38);
        sg.gain.setValueAtTime(0.001, now);
        sg.gain.exponentialRampToValueAtTime(Math.min(0.52, (morphId === "singularity" ? 0.44 : 0.32) * boost), now + 0.14);
        sg.gain.exponentialRampToValueAtTime(0.001, now + 1.45);
        sub.connect(sg);
        sg.connect(masterGain);
        sub.start(now);
        sub.stop(now + 1.48);

        for (var i = 0; i < 6; i++) {
          var t = now + (morphId === "singularity" ? 0.20 : 0.03) + i * 0.072;
          var freq = scale[(i * 2) % scale.length] * (i >= 4 ? 2 : 1);
          var osc = ac.createOscillator();
          var mod = ac.createOscillator();
          var modG = ac.createGain();
          var eg = ac.createGain();
          osc.type = dimKey === "celadon" ? "sine" : "triangle";
          osc.frequency.setValueAtTime(freq, t);
          mod.type = "sine";
          mod.frequency.setValueAtTime(freq * (dimKey === "mercury" ? 2.41 : 2.0), t);
          modG.gain.setValueAtTime(freq * 0.56, t);
          modG.gain.exponentialRampToValueAtTime(0.4, t + 0.48);
          eg.gain.setValueAtTime(0.0001, t);
          eg.gain.linearRampToValueAtTime(0.105, t + 0.015);
          eg.gain.exponentialRampToValueAtTime(0.0008, t + 1.35);
          mod.connect(modG);
          modG.connect(osc.frequency);
          osc.connect(eg);
          eg.connect(masterGain);
          if (delayBus) eg.connect(delayBus);
          mod.start(t);
          osc.start(t);
          mod.stop(t + 1.38);
          osc.stop(t + 1.38);
        }
        syncAmbientDrone();
      }

      // --- 机械乱序解码、巨幅背景排版爆发与变形徽标 ---
      var scrambleTimer = null;
      var GLYPHS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789//";
      function scrambleText(el, targetStr) {
        if (!el) return;
        clearInterval(scrambleTimer);
        var step = 0;
        var totalSteps = 12;
        scrambleTimer = setInterval(function() {
          step++;
          if (step >= totalSteps) {
            el.textContent = targetStr;
            clearInterval(scrambleTimer);
            return;
          }
          var out = "";
          var reveal = Math.floor((step / totalSteps) * targetStr.length);
          for (var i = 0; i < targetStr.length; i++) {
            var ch = targetStr[i];
            if (i < reveal || ch === " " || ch === "/") {
              out += ch;
            } else {
              out += GLYPHS[Math.floor(Math.random() * GLYPHS.length)];
            }
          }
          el.textContent = out;
        }, 28);
      }

      var kineticBurstTimer = null;
      function triggerKineticWordBurst(wordStr) {
        var kw = document.getElementById("floraKineticWord");
        if (!kw) return;
        kw.textContent = wordStr;
        kw.classList.add("burst");
        clearTimeout(kineticBurstTimer);
        kineticBurstTimer = setTimeout(function() {
          kw.classList.remove("burst");
        }, 1050);
      }

      var morphToastTimer = null;
      function showMorphBadge(text) {
        var el = document.getElementById("floraMorphToast");
        if (!el) return;
        el.textContent = "MORPH // " + text;
        el.classList.add("show");
        clearTimeout(morphToastTimer);
        morphToastTimer = setTimeout(function() {
          el.classList.remove("show");
        }, 2700);
      }

      // --- D1 偏好异步防抖持久化 (450ms 防抖保护边缘限频) ---
      var saveTimer = null;
      function persistPrefsDebounced() {
        clearTimeout(saveTimer);
        saveTimer = setTimeout(function() {
          fetch("/api/prefs", {
            method: "POST",
            credentials: "same-origin",
            headers: {
              "Content-Type": "application/json",
              "X-Portal-Action": "1"
            },
            body: JSON.stringify({
              theme: state.theme,
              dim: state.dim,
              sound: state.sound
            })
          }).catch(function() {});
        }, 450);
      }

      // --- 史诗运镜、长按奇点蓄力、影院震屏与变形状态机 ---
      var GOLDEN_ANGLE = 2.399963229728653;
      var PETAL_COUNT = 88;
      var canvas = document.getElementById("floraBgCanvas");
      var stageDom = document.getElementById("floraStage");
      var rafId = 0;
      var running = false;
      var vw = 1280, vh = 800, dpr = 1;
      var rotY = 0.35;
      var rotX = 0.44;
      var velY = 0;
      var velX = 0;
      var userZoom = 1.0;
      var targetZoom = 1.0;
      var isDragging = false;
      var isHoldingCharge = false;
      var holdStartMs = 0;
      var chargeLevel = 0.0;
      var shakeAmp = 0.0;
      var dragMovedPx = 0;
      var dragLastX = 0, dragLastY = 0;
      var pointerNormX = 0, pointerNormY = 0;
      var smoothLightX = 0, smoothLightY = -0.22;
      var scrollYVal = 0;
      var interactedOnce = false;

      var pulseState = {
        active: false,
        startMs: 0,
        durationMs: 1450
      };

      var morphState = {
        active: false,
        mode: "singularity",
        modeCode: 0,
        fromDim: state.dim,
        toDim: state.dim,
        startMs: 0,
        durationMs: 1950,
        swappedChimera: false
      };

      var chimeraCurr = new Float32Array(PETAL_COUNT);
      var chimeraNext = new Float32Array(PETAL_COUNT);
      var CHIMERA_SUB_KEYS = ["prism", "mercury", "telemetry", "magma", "celadon"];
      for (var ci0 = 0; ci0 < PETAL_COUNT; ci0++) {
        chimeraCurr[ci0] = ci0 % 5;
        chimeraNext[ci0] = (ci0 * 3 + 2) % 5;
      }

      function markUserInteracted() {
        if (interactedOnce) return;
        interactedOnce = true;
        var hint = document.getElementById("floraGestureHint");
        if (hint) hint.classList.add("faded");
      }

      function triggerClickShockwave(strength) {
        pulseState.active = true;
        pulseState.startMs = performance.now();
        shakeAmp = Math.max(shakeAmp, (strength || 1.0) * 6.5);
        playPulseRippleChime();
      }

      function isAnyModalOpen() {
        var qm = document.getElementById("qrModal");
        var fm = document.getElementById("fbModal");
        return Boolean((qm && qm.classList.contains("open")) || (fm && fm.classList.contains("open")));
      }

      // =========================================================================
      // 引擎 A：原生 WebGL 1.0 (2.22x 线性真 HDR + 128 瓣巨构 + 24 极光绶带 + 通天圣光柱 + 2万星钻点云)
      // =========================================================================
      var glEngine = null;

      function mat4Perspective(out, fovy, aspect, near, far) {
        var f = 1.0 / Math.tan(fovy * 0.5);
        var nf = 1.0 / (near - far);
        out[0] = f / aspect; out[1] = 0; out[2] = 0; out[3] = 0;
        out[4] = 0; out[5] = f; out[6] = 0; out[7] = 0;
        out[8] = 0; out[9] = 0; out[10] = (far + near) * nf; out[11] = -1;
        out[12] = 0; out[13] = 0; out[14] = (2 * far * near) * nf; out[15] = 0;
        return out;
      }

      function mat4OrbitView(out, rx, ry, dist, shiftX, shiftY) {
        var cx = Math.cos(rx), sx = Math.sin(rx);
        var cy = Math.cos(ry), sy = Math.sin(ry);
        out[0] = cy;        out[1] = sx * sy;   out[2] = -cx * sy;  out[3] = 0;
        out[4] = 0;         out[5] = cx;        out[6] = sx;        out[7] = 0;
        out[8] = sy;        out[9] = -sx * cy;  out[10] = cx * cy;  out[11] = 0;
        out[12] = shiftX;   out[13] = shiftY;   out[14] = -dist;    out[15] = 1;
        return out;
      }

      function projectPointToUv(px, py, pz, view, proj) {
        var vx = view[0] * px + view[4] * py + view[8] * pz + view[12];
        var vy = view[1] * px + view[5] * py + view[9] * pz + view[13];
        var vz = view[2] * px + view[6] * py + view[10] * pz + view[14];
        var cx = proj[0] * vx;
        var cy = proj[5] * vy;
        var cw = -vz;
        if (cw < 0.05) return [0.5, 0.5];
        return [
          Math.max(0.05, Math.min(0.95, (cx / cw) * 0.5 + 0.5)),
          Math.max(0.05, Math.min(0.95, (cy / cw) * 0.5 + 0.5))
        ];
      }

      function buildSculptureGeometry() {
        var U_SEG = 12;
        var V_SEG = 18;
        var cols = U_SEG + 1;
        var rows = V_SEG + 1;
        var vertsPerPetal = cols * rows;

        var STAMEN_COUNT = 72;
        var ST_ROWS = 8;
        var CORE_RINGS = 12;
        var CORE_SEGS = 18;
        var STEM_RINGS = 22;
        var STEM_SEGS = 10;

        // 88*247 (21,736) + 72*16 (1,152) + 13*19 (247) + 23*11 (253) = 23,388 高细分平滑顶点 (< 65,535)
        var totalVerts = PETAL_COUNT * vertsPerPetal
          + STAMEN_COUNT * (ST_ROWS * 2)
          + (CORE_RINGS + 1) * (CORE_SEGS + 1)
          + (STEM_RINGS + 1) * (STEM_SEGS + 1);

        var posArr = new Float32Array(totalVerts * 3);
        var normArr = new Float32Array(totalVerts * 3);
        var uvArr = new Float32Array(totalVerts * 2);
        var metaArr = new Float32Array(totalVerts * 4);
        var centerArr = new Float32Array(totalVerts * 3);
        var indices = [];

        var vPtr = 0;

        function evalPetalPoint(frac, theta, pitch, len, wid, curl, cup, seed, uNorm, vNorm) {
          var u = uNorm * 2.0 - 1.0;
          var v = vNorm;
          // 皇家重瓣圣莲饱满圆拱轮廓：在 v=0.80 处仍保持 85% 丰盈瓣宽，末端优雅圆拱收尖，彻底告别细尖松果刺！
          var archSin = Math.sin(Math.pow(Math.max(0.001, v), 0.76) * Math.PI);
          var widthProfile = Math.pow(Math.max(0.0001, archSin), 0.48) * (1.0 - 0.04 * v) + 0.10 * (1.0 - v) * (1.0 - v);
          var localW = u * wid * widthProfile;

          var sinP = Math.sin(pitch), cosP = Math.cos(pitch);
          // S 型昂扬向上莲台曲线：内层高耸托举浑天仪圣晶核，中层丰盈抱合，外层舒展悬浮于涟漪圣湖之上
          var radialR = 0.10 + len * (0.18 * v + 0.88 * Math.pow(v, 1.24)) * sinP;
          var crownLift = (1.0 - frac * 0.55) * 0.24 * Math.sin(v * Math.PI * 0.75);
          var heightY = -0.14 + len * (Math.pow(v, 0.74) * cosP * 0.98 + Math.sin(v * Math.PI * 0.80) * 0.20 + crownLift)
            - Math.pow(Math.max(0.0, v - 0.66), 2.1) * curl * len;

          var env = Math.sin(v * Math.PI);
          var cupLift = (u * u * 0.82) * cup * wid * env;
          var midCrease = -Math.exp(-Math.abs(u) * 5.5) * 0.045 * wid * env;
          var ruffle = Math.sin(v * 6.5 + seed * 6.283) * (u * u * u) * 0.028 * wid * env;
          var normalOff = cupLift + midCrease + ruffle;

          var radDirX = Math.cos(theta), radDirZ = Math.sin(theta);
          var sideX = -radDirZ, sideZ = radDirX;
          var upX = -radDirX * cosP * 0.42;
          var upY = 0.90;
          var upZ = -radDirZ * cosP * 0.42;

          return [
            radDirX * radialR + sideX * localW + upX * normalOff,
            heightY + upY * normalOff,
            radDirZ * radialR + sideZ * localW + upZ * normalOff
          ];
        }

        // 1. 88 片高细分黄金角盛世皇家莲华花冠 (丰盈宽瓣层层高耸绽放，托举悬浮浑天仪日冕圣晶核)
        for (var p = 0; p < PETAL_COUNT; p++) {
          var frac = p / (PETAL_COUNT - 1);
          var theta = p * GOLDEN_ANGLE;
          var pitch = 0.22 + Math.pow(frac, 0.84) * 1.02;
          var len = 0.58 + Math.pow(frac, 0.85) * 1.54;
          var wid = 0.26 + Math.sin(frac * Math.PI * 0.78 + 0.28) * 0.46;
          var curl = 0.06 + frac * 0.26;
          var cup = 0.40 - frac * 0.12;
          var seed = ((Math.sin(p * 12.9898) * 43758.5453) % 1 + 1) % 1;
          var cPt = evalPetalPoint(frac, theta, pitch, len, wid, curl, cup, seed, 0.5, 0.56);
          var baseVert = vPtr;

          for (var r = 0; r <= V_SEG; r++) {
            var vN = r / V_SEG;
            var epsV = 0.014;
            // 在计算横向切向量 ∂P/∂u 时将 v 钳位至 <=0.94，彻底避免 v=1.0 瓣尖宽度归零处法线翻转产生鱼尾三角！
            var vSafeU = Math.min(0.94, Math.max(0.04, vN));
            for (var c = 0; c <= U_SEG; c++) {
              var uN = c / U_SEG;
              var epsU = 0.018;
              var P = evalPetalPoint(frac, theta, pitch, len, wid, curl, cup, seed, uN, vN);
              var Pu = evalPetalPoint(frac, theta, pitch, len, wid, curl, cup, seed, Math.min(1, uN + epsU), vSafeU);
              var Pm = evalPetalPoint(frac, theta, pitch, len, wid, curl, cup, seed, Math.max(0, uN - epsU), vSafeU);
              var Pv = evalPetalPoint(frac, theta, pitch, len, wid, curl, cup, seed, uN, Math.min(1, vN + epsV));
              var Pn = evalPetalPoint(frac, theta, pitch, len, wid, curl, cup, seed, uN, Math.max(0, vN - epsV));

              var dUx = Pu[0] - Pm[0], dUy = Pu[1] - Pm[1], dUz = Pu[2] - Pm[2];
              var dVx = Pv[0] - Pn[0], dVy = Pv[1] - Pn[1], dVz = Pv[2] - Pn[2];
              var nx = dUy * dVz - dUz * dVy;
              var ny = dUz * dVx - dUx * dVz;
              var nz = dUx * dVy - dUy * dVx;
              var nL = Math.hypot(nx, ny, nz) || 1;

              posArr[vPtr * 3] = P[0];
              posArr[vPtr * 3 + 1] = P[1];
              posArr[vPtr * 3 + 2] = P[2];
              normArr[vPtr * 3] = nx / nL;
              normArr[vPtr * 3 + 1] = ny / nL;
              normArr[vPtr * 3 + 2] = nz / nL;
              uvArr[vPtr * 2] = uN;
              uvArr[vPtr * 2 + 1] = vN;
              metaArr[vPtr * 4] = p;
              metaArr[vPtr * 4 + 1] = frac;
              metaArr[vPtr * 4 + 2] = 0.0;
              metaArr[vPtr * 4 + 3] = chimeraCurr[p];
              centerArr[vPtr * 3] = cPt[0];
              centerArr[vPtr * 3 + 1] = cPt[1];
              centerArr[vPtr * 3 + 2] = cPt[2];
              vPtr++;
            }
          }

          for (var r2 = 0; r2 < V_SEG; r2++) {
            for (var c2 = 0; c2 < U_SEG; c2++) {
              var i0 = baseVert + r2 * cols + c2;
              var i1 = i0 + 1;
              var i2 = i0 + cols;
              var i3 = i2 + 1;
              indices.push(i0, i2, i1, i1, i2, i3);
            }
          }
        }

        // 2. 72 根修长昂扬弧形光导脉冲花蕊 (从莲心向上舒展吐蕊，清晰跃出内层花盏，aMeta.z = 1.0)
        for (var s = 0; s < STAMEN_COUNT; s++) {
          var sf = s / (STAMEN_COUNT - 1);
          var sTheta = s * GOLDEN_ANGLE + 0.35;
          var sPitch = 0.14 + sf * 0.52;
          var sLen = 0.62 + sf * 0.46;
          var sBase = vPtr;
          var sideSx = -Math.sin(sTheta), sideSz = Math.cos(sTheta);
          var tipAnchorX = Math.cos(sTheta) * Math.sin(sPitch) * sLen;
          var tipAnchorY = Math.cos(sPitch) * sLen;
          var tipAnchorZ = Math.sin(sTheta) * Math.sin(sPitch) * sLen;

          for (var sr = 0; sr < ST_ROWS; sr++) {
            var sv = sr / (ST_ROWS - 1);
            var curP = sPitch * (0.45 + sv * 0.82);
            var rad = sv * sLen;
            var cx3 = Math.cos(sTheta) * Math.sin(curP) * rad;
            var cy3 = Math.cos(curP) * rad - 0.02;
            var cz3 = Math.sin(sTheta) * Math.sin(curP) * rad;
            var halfW = sv > 0.80 ? 0.024 : 0.009;

            for (var side = -1; side <= 1; side += 2) {
              posArr[vPtr * 3] = cx3 + sideSx * halfW * side;
              posArr[vPtr * 3 + 1] = cy3;
              posArr[vPtr * 3 + 2] = cz3 + sideSz * halfW * side;
              normArr[vPtr * 3] = Math.cos(sTheta);
              normArr[vPtr * 3 + 1] = 0.65;
              normArr[vPtr * 3 + 2] = Math.sin(sTheta);
              uvArr[vPtr * 2] = side < 0 ? 0.0 : 1.0;
              uvArr[vPtr * 2 + 1] = sv;
              metaArr[vPtr * 4] = s;
              metaArr[vPtr * 4 + 1] = sf * 0.34;
              metaArr[vPtr * 4 + 2] = 1.0;
              metaArr[vPtr * 4 + 3] = s % 5;
              centerArr[vPtr * 3] = tipAnchorX;
              centerArr[vPtr * 3 + 1] = tipAnchorY;
              centerArr[vPtr * 3 + 2] = tipAnchorZ;
              vPtr++;
            }
          }
          for (var sr2 = 0; sr2 < ST_ROWS - 1; sr2++) {
            var b0 = sBase + sr2 * 2;
            indices.push(b0, b0 + 2, b0 + 1, b0 + 1, b0 + 2, b0 + 3);
          }
        }

        // 3. 花冠之巅高空悬浮切面太阳圣晶核 (高悬于 y = +1.06 盛放莲心正上方，由三环浑天仪星轨环绕，aMeta.z = 2.0)
        var coreBase = vPtr;
        for (var cr = 0; cr <= CORE_RINGS; cr++) {
          var cv = cr / CORE_RINGS;
          var phi = cv * Math.PI;
          for (var cs = 0; cs <= CORE_SEGS; cs++) {
            var cu = cs / CORE_SEGS;
            var cAng = cu * Math.PI * 2.0;
            var facet = 1.0 + 0.22 * Math.cos(phi * 6.0) * Math.cos(cAng * 8.0);
            var cRad = 0.19 * facet;
            var nxC = Math.sin(phi) * Math.cos(cAng);
            var nyC = Math.cos(phi);
            var nzC = Math.sin(phi) * Math.sin(cAng);
            posArr[vPtr * 3] = nxC * cRad;
            posArr[vPtr * 3 + 1] = nyC * cRad * 1.38 + 1.06;
            posArr[vPtr * 3 + 2] = nzC * cRad;
            normArr[vPtr * 3] = nxC;
            normArr[vPtr * 3 + 1] = nyC;
            normArr[vPtr * 3 + 2] = nzC;
            uvArr[vPtr * 2] = cu;
            uvArr[vPtr * 2 + 1] = cv;
            metaArr[vPtr * 4] = cs;
            metaArr[vPtr * 4 + 1] = 0.0;
            metaArr[vPtr * 4 + 2] = 2.0;
            metaArr[vPtr * 4 + 3] = 3.0;
            centerArr[vPtr * 3] = 0.0;
            centerArr[vPtr * 3 + 1] = 1.06;
            centerArr[vPtr * 3 + 2] = 0.0;
            vPtr++;
          }
        }
        var coreCols = CORE_SEGS + 1;
        for (var cr2 = 0; cr2 < CORE_RINGS; cr2++) {
          for (var cs2 = 0; cs2 < CORE_SEGS; cs2++) {
            var k0 = coreBase + cr2 * coreCols + cs2;
            indices.push(k0, k0 + coreCols, k0 + 1, k0 + 1, k0 + coreCols, k0 + coreCols + 1);
          }
        }

        // 4. 立体圆润自然微弧雕塑花茎与花托萼台 (3D Cylindrical Sculpted Botanical Stem, aMeta.z = 3.0)
        var stemBase = vPtr;
        for (var stR = 0; stR <= STEM_RINGS; stR++) {
          var tv = stR / STEM_RINGS;
          var sy = -0.06 - tv * 2.45;
          var curveX = Math.sin(tv * 2.3) * 0.16;
          var curveZ = -Math.sin(tv * 1.8) * 0.10;
          // 顶部膨大为花托萼杯，向下修长收束为优雅植物茎干
          var tubeR = tv < 0.09 ? (0.16 - tv * 1.15) : (0.056 * (1.0 - tv * 0.35));
          for (var stS = 0; stS <= STEM_SEGS; stS++) {
            var su = stS / STEM_SEGS;
            var sAng = su * Math.PI * 2.0;
            var cnx = Math.cos(sAng), cnz = Math.sin(sAng);
            posArr[vPtr * 3] = curveX + cnx * tubeR;
            posArr[vPtr * 3 + 1] = sy;
            posArr[vPtr * 3 + 2] = curveZ + cnz * tubeR;
            normArr[vPtr * 3] = cnx;
            normArr[vPtr * 3 + 1] = 0.12;
            normArr[vPtr * 3 + 2] = cnz;
            uvArr[vPtr * 2] = su;
            uvArr[vPtr * 2 + 1] = tv;
            metaArr[vPtr * 4] = stS;
            metaArr[vPtr * 4 + 1] = tv;
            metaArr[vPtr * 4 + 2] = 3.0;
            metaArr[vPtr * 4 + 3] = 0.0;
            centerArr[vPtr * 3] = curveX;
            centerArr[vPtr * 3 + 1] = sy;
            centerArr[vPtr * 3 + 2] = curveZ;
            vPtr++;
          }
        }
        var stemCols = STEM_SEGS + 1;
        for (var stR2 = 0; stR2 < STEM_RINGS; stR2++) {
          for (var stS2 = 0; stS2 < STEM_SEGS; stS2++) {
            var sb0 = stemBase + stR2 * stemCols + stS2;
            indices.push(sb0, sb0 + stemCols, sb0 + 1, sb0 + 1, sb0 + stemCols, sb0 + stemCols + 1);
          }
        }

        return {
          pos: posArr,
          norm: normArr,
          uv: uvArr,
          meta: metaArr,
          center: centerArr,
          indices: new Uint16Array(indices),
          totalVerts: totalVerts,
          vertsPerPetal: vertsPerPetal
        };
      }

      function initWebGLPipeline() {
        if (!canvas) return null;
        var gl = null;
        try {
          gl = canvas.getContext("webgl", { alpha: false, antialias: true, depth: true, premultipliedAlpha: false })
            || canvas.getContext("experimental-webgl", { alpha: false, antialias: true, depth: true });
        } catch (e) {
          gl = null;
        }
        if (!gl || typeof gl.createShader !== "function") return null;

        var hp = gl.getShaderPrecisionFormat ? gl.getShaderPrecisionFormat(gl.FRAGMENT_SHADER, gl.HIGH_P) : null;
        var FP = (!hp || hp.precision > 0) ? "precision highp float;" : "precision mediump float;";

        function compileSh(type, src) {
          var sh = gl.createShader(type);
          gl.shaderSource(sh, src);
          gl.compileShader(sh);
          if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
            console.warn("[Flora WebGL] Shader compile fallback:", gl.getShaderInfoLog(sh));
            gl.deleteShader(sh);
            return null;
          }
          return sh;
        }

        function linkProg(vsSrc, fsSrc) {
          var vs = compileSh(gl.VERTEX_SHADER, vsSrc);
          var fs = compileSh(gl.FRAGMENT_SHADER, fsSrc);
          if (!vs || !fs) {
            if (vs) gl.deleteShader(vs);
            if (fs) gl.deleteShader(fs);
            return null;
          }
          var pr = gl.createProgram();
          gl.attachShader(pr, vs);
          gl.attachShader(pr, fs);
          gl.linkProgram(pr);
          var ok = gl.getProgramParameter(pr, gl.LINK_STATUS);
          gl.detachShader(pr, vs);
          gl.detachShader(pr, fs);
          gl.deleteShader(vs);
          gl.deleteShader(fs);
          if (!ok) {
            console.warn("[Flora WebGL] Program link fallback:", gl.getProgramInfoLog(pr));
            gl.deleteProgram(pr);
            return null;
          }
          return pr;
        }

        var quadVS = [
          "precision highp float;",
          "attribute vec2 aQuad;",
          "varying vec2 vUv;",
          "void main() {",
          "  vUv = aQuad * 0.5 + 0.5;",
          "  gl_Position = vec4(aQuad, 0.0, 1.0);",
          "}"
        ].join("\\n");

        // 1. 多层 FBM 分形流体星云 + 星际吸积盘光环 + 十字恒星星野背景 (暗场输出 * 0.45 线性真 HDR 编码)
        var bgFS = [
          FP,
          "varying vec2 vUv;",
          "uniform float uTime;",
          "uniform float uDim;",
          "uniform float uMorph;",
          "uniform float uPulse;",
          "uniform float uCharge;",
          "uniform vec2 uRes;",
          "uniform vec2 uLight;",
          "float hash21(vec2 p) {",
          "  p = fract(p * vec2(234.34, 435.345));",
          "  p += dot(p, p + 34.23);",
          "  return fract(p.x * p.y);",
          "}",
          "float noise2D(vec2 p) {",
          "  vec2 i = floor(p);",
          "  vec2 f = fract(p);",
          "  f = f * f * (3.0 - 2.0 * f);",
          "  float a = hash21(i);",
          "  float b = hash21(i + vec2(1.0, 0.0));",
          "  float c = hash21(i + vec2(0.0, 1.0));",
          "  float d = hash21(i + vec2(1.0, 1.0));",
          "  return mix(mix(a, b, f.x), mix(c, d, f.x), f.y);",
          "}",
          "float fbmNebula(vec2 p) {",
          "  float v = 0.0;",
          "  float amp = 0.5;",
          "  mat2 rot = mat2(0.8, 0.6, -0.6, 0.8);",
          "  for (int i = 0; i < 4; i++) {",
          "    v += amp * noise2D(p);",
          "    p = rot * p * 2.08 + vec2(1.7, 9.2);",
          "    amp *= 0.5;",
          "  }",
          "  return v;",
          "}",
          "void main() {",
          "  vec2 asp = vec2(uRes.x / max(1.0, uRes.y), 1.0);",
          "  vec2 p = (vUv - 0.5) * asp;",
          "  vec2 lp = p - uLight * vec2(0.32, -0.24);",
          "  float r = length(p);",
          "  float lr = length(lp);",
          "  float ang = atan(p.y, p.x);",
          "  vec2 swirlUv = p * 2.4 + vec2(cos(ang * 2.0 - uTime * 0.18), sin(ang * 2.0 - uTime * 0.18)) * 0.45;",
          "  float fbm1 = fbmNebula(swirlUv + uTime * 0.08);",
          "  float fbm2 = fbmNebula(swirlUv * 1.8 - uTime * 0.12 + fbm1 * 1.4);",
          "  float accretion = exp(-abs(r * 1.25 - 0.52 + uCharge * 0.25) * 5.2) * (0.55 + 0.45 * fbm2);",
          "  float rays = pow(max(0.0001, 0.5 + 0.5 * sin(ang * 12.0 + fbm1 * 4.0 - uTime * 0.8)), 2.2);",
          "  vec3 topC = vec3(0.008, 0.010, 0.032);",
          "  vec3 botC = vec3(0.028, 0.022, 0.088);",
          "  vec3 glowC = vec3(0.82, 0.24, 1.0);",
          "  vec3 secC = vec3(0.14, 0.82, 1.0);",
          "  if (uDim < 0.5) {",
          "    topC = vec3(0.965, 0.950, 0.918);",
          "    botC = vec3(0.868, 0.838, 0.788);",
          "    glowC = vec3(0.30, 0.56, 0.50);",
          "    secC = vec3(0.82, 0.64, 0.28);",
          "  } else if (uDim < 1.5) {",
          "    topC = vec3(0.005, 0.007, 0.014);",
          "    botC = vec3(0.028, 0.038, 0.058);",
          "    glowC = vec3(0.78, 0.86, 1.0);",
          "    secC = vec3(0.38, 0.60, 0.90);",
          "  } else if (uDim < 2.5) {",
          "    topC = vec3(0.002, 0.010, 0.020);",
          "    botC = vec3(0.008, 0.048, 0.085);",
          "    glowC = vec3(0.06, 0.90, 1.0);",
          "    secC = vec3(0.16, 0.50, 1.0);",
          "  } else if (uDim > 3.5 && uDim < 4.5) {",
          "    topC = vec3(0.014, 0.003, 0.002);",
          "    botC = vec3(0.065, 0.014, 0.005);",
          "    glowC = vec3(1.0, 0.34, 0.05);",
          "    secC = vec3(1.0, 0.78, 0.14);",
          "  } else if (uDim > 4.5) {",
          "    topC = vec3(0.007, 0.008, 0.022);",
          "    botC = vec3(0.032, 0.036, 0.085);",
          "    glowC = vec3(0.22, 0.78, 1.0);",
          "    secC = vec3(1.0, 0.74, 0.20);",
          "  }",
          "  vec3 col = mix(botC, topC, vUv.y);",
          "  if (uDim < 0.5) {",
          "    col -= vec3(0.06, 0.05, 0.04) * fbm2 * 0.55;",
          "    col = mix(col, col - vec3(0.10, 0.07, 0.05), smoothstep(0.35, 1.22, r));",
          "    col += mix(glowC, secC, fbm1) * exp(-lr * 1.8) * 0.20;",
          "    gl_FragColor = vec4(clamp(col, 0.0, 1.0), 1.0);",
          "    return;",
          "  }",
          "  vec3 nebCol = mix(glowC, secC, fbm2) * pow(max(0.0001, fbm1), 1.6) * exp(-r * 1.05) * 0.72;",
          "  col += nebCol + mix(secC, glowC, rays) * accretion * 0.65;",
          "  col += glowC * exp(-lr * 2.1) * (0.35 + 0.32 * rays);",
          "  vec2 starGrid = floor(p * 46.0);",
          "  vec2 starF = fract(p * 46.0) - 0.5;",
          "  float sh = hash21(starGrid);",
          "  if (sh > 0.965) {",
          "    float tw = 0.4 + 0.6 * sin(uTime * 3.5 + sh * 120.0);",
          "    float sd = length(starF);",
          "    col += mix(vec3(1.0), secC, 0.4) * exp(-sd * 22.0) * tw * 1.15;",
          "  }",
          "  if (uMorph > 0.001) {",
          "    float ringR = uMorph * 1.62;",
          "    float shock = exp(-abs(r - ringR) * 22.0) * sin(uMorph * 3.14159);",
          "    col += mix(glowC, vec3(1.0), 0.45) * shock * 1.85;",
          "  }",
          "  if (uPulse > 0.001) {",
          "    float pR = uPulse * 1.42;",
          "    float pRing = exp(-abs(r - pR) * 26.0) * (1.0 - uPulse);",
          "    col += secC * pRing * 1.45;",
          "  }",
          "  col *= 1.0 - smoothstep(0.45, 1.45, r) * (0.55 + uCharge * 0.35);",
          "  gl_FragColor = vec4(col * 0.45, 1.0);",
          "}"
        ].join("\\n");

        // 2. 128 瓣神殿巨构 + 24 条穿花三维极光流光绶带 + 圣晶核 + 双螺旋根系着色器
        var petalVS = [
          "precision highp float;",
          "attribute vec3 aPos;",
          "attribute vec3 aNorm;",
          "attribute vec2 aUv;",
          "attribute vec4 aMeta;",
          "attribute vec3 aCenter;",
          "uniform mat4 uProj;",
          "uniform mat4 uView;",
          "uniform float uTime;",
          "uniform float uMorph;",
          "uniform float uMorphMode;",
          "uniform float uPulse;",
          "uniform float uCharge;",
          "uniform vec3 uCursorWorld;",
          "varying vec3 vWorldPos;",
          "varying vec3 vNormal;",
          "varying vec2 vUv;",
          "varying vec4 vMeta;",
          "varying float vLaser;",
          "varying float vCursorGlow;",
          "vec3 rotYVec(vec3 v, float a) {",
          "  float c = cos(a), s = sin(a);",
          "  return vec3(v.x * c + v.z * s, v.y, -v.x * s + v.z * c);",
          "}",
          "void main() {",
          "  vec3 p = aPos;",
          "  vec3 n = aNorm;",
          "  float idx = aMeta.x;",
          "  float frac = aMeta.y;",
          "  float kind = aMeta.z;",
          "  float laser = 0.0;",
          "  float curGlow = 0.0;",
          "  if (kind > 1.5 && kind < 2.5) {",
          "    p.y -= 1.06;",
          "    p = rotYVec(p, -uTime * (1.45 + uCharge * 6.0));",
          "    n = rotYVec(n, -uTime * (1.45 + uCharge * 6.0));",
          "    p.y += 1.06 + sin(uTime * 2.4) * 0.05;",
          "    p *= 1.0 + sin(uTime * 3.8) * 0.05 + uCharge * 0.35;",
          "  } else if (kind > 2.5) {",
          "    float sway = sin(uTime * 1.5 - frac * 4.2 + idx) * 0.03 * frac;",
          "    p.x += sway;",
          "  } else {",
          "    float tipFade = sin(aUv.y * 3.14159);",
          "    float wave = sin(uTime * 1.85 - frac * 6.2 + aUv.y * 4.0) * 0.038 * tipFade;",
          "    float breath = sin(uTime * 1.22) * 0.042 * (0.35 + frac);",
          "    p += n * wave + normalize(aPos + vec3(0.0, 0.25, 0.0)) * breath * aUv.y;",
          "    float cDist = length(aCenter - uCursorWorld);",
          "    curGlow = smoothstep(1.55, 0.15, cDist);",
          "    p += vec3(0.0, 1.0, 0.0) * (curGlow * 0.12 * aUv.y);",
          "  }",
          "  if (uCharge > 0.001 && kind < 1.5) {",
          "    float pull = uCharge * 0.68;",
          "    p = rotYVec(p * (1.0 - pull * (0.45 + frac * 0.42)), uCharge * (2.8 + frac * 2.2));",
          "    p += vec3(sin(uTime * 42.0 + idx), cos(uTime * 37.0 + idx), sin(uTime * 49.0)) * (0.035 * uCharge);",
          "    laser = max(laser, uCharge * 0.85);",
          "  }",
          "  if (uPulse > 0.001 && kind < 1.5) {",
          "    float pWave = exp(-abs(frac - uPulse * 1.22) * 10.0) * (1.0 - uPulse * 0.6);",
          "    p += vec3(0.0, 1.0, 0.0) * (pWave * 0.16 * aUv.y);",
          "    laser = max(laser, pWave * 1.15);",
          "  }",
          "  if (uMorph > 0.001) {",
          "    float s = sin(uMorph * 3.14159265);",
          "    if (uMorphMode < 0.5) {",
          "      if (uMorph < 0.42) {",
          "        float k = uMorph / 0.42;",
          "        float ease = k * k;",
          "        p = rotYVec(p * (1.0 - ease * 0.98), ease * (7.2 + frac * 4.8));",
          "      } else if (uMorph < 0.50) {",
          "        p *= 0.025;",
          "        laser = 1.4;",
          "      } else {",
          "        float k2 = (uMorph - 0.50) / 0.50;",
          "        float burst = 1.0 + sin(k2 * 3.14159265) * 0.65 * (1.0 - k2);",
          "        p = rotYVec(p * min(1.52, k2 * 1.24) * burst, -(1.0 - k2) * 4.4);",
          "        laser = max(laser, (1.0 - k2) * 1.15);",
          "      }",
          "    } else if (uMorphMode < 1.5) {",
          "      float swirlA = s * (4.2 + frac * 3.2);",
          "      vec3 local = p - aCenter;",
          "      local = rotYVec(local, s * 6.2 + idx * 0.25 * s);",
          "      vec3 cOut = rotYVec(aCenter, swirlA) * (1.0 + s * (0.65 + frac * 0.55));",
          "      cOut.y += sin(uMorph * 6.283 + idx * 0.42) * 0.55 * s;",
          "      p = cOut + local;",
          "      n = rotYVec(n, swirlA);",
          "    } else if (uMorphMode < 2.5) {",
          "      float scan = uMorph < 0.5 ? (1.0 - uMorph * 2.0) : ((uMorph - 0.5) * 2.0);",
          "      float d = abs(frac - scan);",
          "      if (d < 0.28) {",
          "        float w = 1.0 - d / 0.28;",
          "        laser = max(laser, w * 1.35);",
          "        p += normalize(aCenter + vec3(0.0, 0.3, 0.0)) * (0.36 * w);",
          "      }",
          "    } else if (uMorphMode < 3.5) {",
          "      float fold = s;",
          "      float rHoriz = length(p.xz);",
          "      vec2 dirXZ = rHoriz > 0.001 ? (p.xz / rHoriz) : vec2(1.0, 0.0);",
          "      vec3 budPos = vec3(dirXZ.x * rHoriz * 0.16, length(p) * 0.96 - 0.04, dirXZ.y * rHoriz * 0.16);",
          "      p = rotYVec(mix(p, budPos, fold), fold * 3.8);",
          "    } else {",
          "      vec3 drift = normalize(aCenter + vec3(sin(idx), cos(idx * 1.7), sin(idx * 2.3)) * 0.35);",
          "      p += drift * (s * (0.85 + frac * 0.75));",
          "      p.y += sin(idx * 1.9 + uMorph * 6.28) * 0.55 * s;",
          "    }",
          "  }",
          "  vWorldPos = p;",
          "  vNormal = normalize(n);",
          "  vUv = aUv;",
          "  vMeta = aMeta;",
          "  vLaser = laser;",
          "  vCursorGlow = curGlow;",
          "  gl_Position = uProj * uView * vec4(p, 1.0);",
          "}"
        ].join("\\n");

        // 片元着色器：深渊丝绒 AO 暗部 + 2.22x 真 HDR 高光放射 (范围 0.0 ~ 2.20，写入前 * 0.45 完美保留真 HDR 而不雾化花瓣细节)
        var petalFS = [
          FP,
          "varying vec3 vWorldPos;",
          "varying vec3 vNormal;",
          "varying vec2 vUv;",
          "varying vec4 vMeta;",
          "varying float vLaser;",
          "varying float vCursorGlow;",
          "uniform float uTime;",
          "uniform float uDim;",
          "uniform float uFromDim;",
          "uniform float uToDim;",
          "uniform float uMorph;",
          "uniform vec3 uLightDir;",
          "uniform vec3 uCamPos;",
          "float hash21(vec2 p) {",
          "  p = fract(p * vec2(123.34, 456.21));",
          "  p += dot(p, p + 45.32);",
          "  return fract(p.x * p.y);",
          "}",
          "float cracklePattern(vec2 uv) {",
          "  vec2 g = floor(uv);",
          "  vec2 f = fract(uv);",
          "  float d1 = 8.0;",
          "  float d2 = 8.0;",
          "  for (int y = -1; y <= 1; y++) {",
          "    for (int x = -1; x <= 1; x++) {",
          "      vec2 o = vec2(float(x), float(y));",
          "      vec2 r = o + vec2(hash21(g + o), hash21(g + o + 17.3)) - f;",
          "      float d = dot(r, r);",
          "      if (d < d1) { d2 = d1; d1 = d; } else if (d < d2) { d2 = d; }",
          "    }",
          "  }",
          "  return 1.0 - smoothstep(0.0, 0.085, sqrt(max(0.0, d2)) - sqrt(max(0.0, d1)));",
          "}",
          "void main() {",
          "  vec3 N = normalize(vNormal);",
          "  vec3 V = normalize(uCamPos - vWorldPos);",
          "  if (dot(N, V) < 0.0) N = -N;",
          "  vec3 L = normalize(uLightDir);",
          "  vec3 H = normalize(L + V);",
          "  float ndotl = max(0.0, dot(N, L));",
          "  float wrap = max(0.0, (dot(N, L) + 0.35) / 1.35);",
          "  float ndotv = max(0.001, dot(N, V));",
          "  float fres = pow(max(0.0001, 1.0 - ndotv), 2.5);",
          "  float cavityAO = mix(0.12, 1.0, smoothstep(0.0, 0.62, vUv.y)) * mix(0.38, 1.0, vMeta.y);",
          "  float petalRimMask = smoothstep(0.76, 0.99, abs(vUv.x * 2.0 - 1.0)) + smoothstep(0.88, 1.0, vUv.y);",
          "  petalRimMask = clamp(petalRimMask, 0.0, 1.0);",
          "  float uSym = abs(vUv.x * 2.0 - 1.0);",
          "  float midVein = exp(-uSym * 26.0);",
          "  float sideVein = exp(-abs(fract(vUv.y * 8.5 - uSym * 2.5) - 0.5) * 15.0) * smoothstep(0.04, 0.80, uSym) * 0.72;",
          "  float energyFlow = exp(-abs(fract(vUv.y * 1.35 - uTime * 0.92 + vMeta.y * 0.85) - 0.5) * 12.0) * midVein;",
          "  float activeDim = (uMorph > 0.001 && uMorph < 0.5) ? uFromDim : ((uMorph >= 0.5) ? uToDim : uDim);",
          "  float matId = activeDim > 4.5 ? vMeta.w : activeDim;",
          "  float hdrEncode = uDim < 0.5 ? 1.0 : 0.45;",
          "  float kind = vMeta.z;",
          "  vec3 col = vec3(0.0);",
          "  float alpha = 0.96;",
          "  if (kind > 2.5) {",
          "    float upPulse = exp(-abs(fract(vUv.y * 2.4 + uTime * 1.15 + vMeta.x * 0.17) - 0.5) * 13.0);",
          "    vec3 rootBase = matId < 0.5 ? vec3(0.24, 0.44, 0.39) : (matId > 3.5 ? vec3(0.18, 0.04, 0.01) : vec3(0.06, 0.12, 0.28));",
          "    vec3 rootPulse = matId < 0.5 ? vec3(0.90, 0.72, 0.28) : (matId > 3.5 ? vec3(2.0, 0.85, 0.18) : vec3(0.55, 1.85, 2.15));",
          "    col = mix(rootBase, rootPulse, upPulse * 0.92 + fres * 0.35);",
          "    alpha = (1.0 - vUv.y * 0.85) * 0.90;",
          "  } else if (kind > 1.5) {",
          "    float facetSpark = pow(max(0.0001, dot(N, H)), 32.0);",
          "    vec3 cCore = matId < 0.5 ? vec3(0.88, 0.68, 0.26) : (matId > 3.5 ? vec3(1.55, 0.72, 0.16) : (matId > 1.5 && matId < 2.5 ? vec3(0.32, 1.45, 1.65) : vec3(1.42, 0.82, 1.72)));",
          "    col = cCore * (0.72 + 0.25 * sin(uTime * 4.0) + fres * 0.65 + facetSpark * 0.85);",
          "  } else if (kind > 0.5) {",
          "    float tipGlow = smoothstep(0.70, 1.0, vUv.y);",
          "    float filamentPulse = exp(-abs(fract(vUv.y - uTime * 1.45 + vMeta.x * 0.11) - 0.5) * 12.0);",
          "    vec3 stemC = matId < 0.5 ? vec3(0.28, 0.46, 0.41) : vec3(0.14, 0.20, 0.38);",
          "    vec3 pollenC = matId < 0.5 ? vec3(0.92, 0.70, 0.22) : (matId > 3.5 ? vec3(1.85, 1.15, 0.25) : (matId > 1.5 && matId < 2.5 ? vec3(0.35, 1.75, 1.95) : vec3(1.85, 1.38, 0.55)));",
          "    col = mix(stemC * (0.35 + wrap * 0.5), pollenC, max(tipGlow, filamentPulse * 0.65));",
          "  } else if (matId < 0.5) {",
          "    vec3 jadeDeep = vec3(0.18, 0.40, 0.36);",
          "    vec3 jadeMid = vec3(0.46, 0.68, 0.63);",
          "    vec3 jadeLight = vec3(0.86, 0.92, 0.88);",
          "    float shadeT = clamp((0.15 + wrap * 0.56 + vUv.y * 0.30) * cavityAO, 0.0, 1.0);",
          "    col = mix(jadeDeep, mix(jadeMid, jadeLight, shadeT), shadeT);",
          "    float crack = cracklePattern(vUv * vec2(8.5, 15.0) + vMeta.x * 0.37);",
          "    col = mix(col, vec3(0.14, 0.28, 0.25), crack * 0.45);",
          "    float goldMask = clamp(midVein + sideVein * 0.58, 0.0, 1.0);",
          "    vec3 gold = vec3(0.86, 0.68, 0.28) * (0.85 + 0.55 * pow(max(0.0001, dot(N, H)), 22.0));",
          "    col = mix(col, gold, goldMask * 0.76);",
          "    col += vec3(0.96, 0.98, 0.95) * pow(max(0.0001, dot(N, H)), 38.0) * 0.34;",
          "    col = mix(col, vec3(0.11, 0.24, 0.22), max(fres * 0.52, petalRimMask * 0.38));",
          "  } else if (matId < 1.5) {",
          "    float ripple = sin(vUv.y * 26.0 - uTime * 3.0 + vMeta.x) * 0.09;",
          "    vec3 Nr = normalize(N + vec3(ripple, ripple * 0.5, -ripple));",
          "    vec3 R = reflect(-V, Nr);",
          "    float band1 = smoothstep(0.18, 0.82, sin(R.y * 6.0 + R.x * 2.8));",
          "    float band2 = pow(max(0.0001, 0.5 + 0.5 * sin(R.z * 8.0 - R.y * 3.5)), 5.0);",
          "    col = mix(vec3(0.015, 0.02, 0.035), vec3(0.68, 0.75, 0.86), (band1 * 0.66 + band2 * 0.34) * cavityAO);",
          "    col += vec3(1.65, 1.75, 1.95) * pow(max(0.0001, dot(Nr, H)), 92.0);",
          "    col += vec3(0.82, 1.12, 1.55) * (petalRimMask * 0.55 + fres * 0.55 + energyFlow * 0.75);",
          "  } else if (matId < 2.5) {",
          "    vec2 gUv = fract(vUv * vec2(10.0, 18.0));",
          "    float wire = 1.0 - smoothstep(0.0, 0.08, min(min(gUv.x, 1.0 - gUv.x), min(gUv.y, 1.0 - gUv.y)));",
          "    float scanBand = exp(-abs(fract(vUv.y - uTime * 0.55) - 0.5) * 16.0);",
          "    col = vec3(0.006, 0.038, 0.075) * cavityAO;",
          "    col += vec3(0.08, 0.85, 1.15) * (wire * 0.52 + midVein * 0.58);",
          "    col += vec3(0.38, 1.55, 1.85) * (petalRimMask * 0.82 + scanBand * 0.65 + fres * 0.62 + energyFlow * 0.85);",
          "    alpha = 0.86;",
          "  } else if (matId < 3.5) {",
          "    float opd = (1.0 - ndotv) * 2.4 + vUv.y * 0.95 + sin(vMeta.x * 0.7 + uTime * 0.7) * 0.3;",
          "    vec3 irid = 0.50 + 0.48 * cos(6.28318 * (opd + vec3(0.0, 0.28, 0.56)));",
          "    vec3 deepGlass = mix(vec3(0.025, 0.012, 0.095), vec3(0.24, 0.06, 0.44), vUv.y) * cavityAO;",
          "    col = mix(deepGlass, irid * 0.76, (0.18 + fres * 0.64) * (0.45 + 0.55 * cavityAO));",
          "    col += vec3(1.55, 1.25, 1.90) * pow(max(0.0001, dot(N, H)), 60.0);",
          "    col += irid * 1.45 * petalRimMask * (0.45 + 0.55 * vMeta.y);",
          "    col += vec3(1.35, 0.68, 1.65) * (energyFlow * 0.85 + midVein * 0.22);",
          "    alpha = 0.93;",
          "  } else {",
          "    float crackM = cracklePattern(vUv * vec2(7.0, 12.5) + vMeta.x * 0.51);",
          "    float pulse = 0.72 + 0.28 * sin(uTime * 3.4 - vUv.y * 5.0 + vMeta.x);",
          "    float fissure = max(crackM * 0.82, max(midVein * 0.96, sideVein * 0.72));",
          "    float heat = fissure * (1.18 - vUv.y * 0.32) * pulse;",
          "    vec3 basalt = vec3(0.018, 0.011, 0.010) * (0.35 + ndotl * 0.85) * (0.35 + 0.65 * cavityAO);",
          "    vec3 lava = mix(vec3(1.05, 0.14, 0.01), vec3(1.95, 1.25, 0.28), smoothstep(0.55, 1.05, heat));",
          "    col = mix(basalt, lava, smoothstep(0.46, 0.88, heat));",
          "    col += vec3(1.55, 0.42, 0.06) * (petalRimMask * 0.68 + fres * 0.38 + energyFlow * 0.75);",
          "  }",
          "  if (vCursorGlow > 0.01) {",
          "    vec3 auraC = matId < 0.5 ? vec3(0.90, 0.72, 0.28) : (matId > 3.5 ? vec3(2.0, 1.25, 0.28) : vec3(0.75, 1.85, 2.15));",
          "    col += auraC * vCursorGlow * (0.35 + fres * 0.95 + midVein * 0.65);",
          "  }",
          "  if (vLaser > 0.01) {",
          "    vec3 lCol = matId < 0.5 ? vec3(0.92, 0.74, 0.32) : vec3(0.95, 1.95, 2.20);",
          "    col += lCol * min(1.4, vLaser * 1.15);",
          "  }",
          "  gl_FragColor = vec4(clamp(col * hdrEncode, 0.0, 1.0), alpha);",
          "}"
        ].join("\\n");

        // 2b. 20,839 颗星钻顶点星座点云着色器 (零额外显存直接复用花瓣 3D 顶点，叶尖与重铸爆发时化作两万颗璀璨星辰)
        var jewelVS = [
          "precision highp float;",
          "attribute vec3 aPos;",
          "attribute vec2 aUv;",
          "attribute vec4 aMeta;",
          "attribute vec3 aCenter;",
          "uniform mat4 uProj;",
          "uniform mat4 uView;",
          "uniform float uTime;",
          "uniform float uMorph;",
          "uniform float uMorphMode;",
          "uniform float uCharge;",
          "uniform float uDpr;",
          "varying float vSpark;",
          "varying float vMat;",
          "vec3 rotYVec(vec3 v, float a) {",
          "  float c = cos(a), s = sin(a);",
          "  return vec3(v.x * c + v.z * s, v.y, -v.x * s + v.z * c);",
          "}",
          "void main() {",
          "  float idx = aMeta.x;",
          "  float frac = aMeta.y;",
          "  float kind = aMeta.z;",
          "  vMat = aMeta.w;",
          "  float isEdgeOrTip = step(0.86, aUv.y) + step(0.88, abs(aUv.x * 2.0 - 1.0));",
          "  float morphActive = step(0.01, uMorph + uCharge);",
          "  vSpark = clamp(isEdgeOrTip * 0.65 + morphActive * 0.95 + step(0.5, kind) * 0.5, 0.0, 1.0);",
          "  if (vSpark < 0.1) {",
          "    gl_Position = vec4(2.0, 2.0, 2.0, 1.0);",
          "    gl_PointSize = 0.0;",
          "    return;",
          "  }",
          "  vec3 p = aPos;",
          "  if (uCharge > 0.001) {",
          "    float pull = uCharge * 0.68;",
          "    p = rotYVec(p * (1.0 - pull * (0.45 + frac * 0.42)), uCharge * (2.8 + frac * 2.2));",
          "  }",
          "  if (uMorph > 0.001) {",
          "    float s = sin(uMorph * 3.14159265);",
          "    if (uMorphMode < 0.5) {",
          "      p = uMorph < 0.46 ? rotYVec(p * (1.0 - (uMorph / 0.46) * 0.96), uMorph * 12.0) : rotYVec(p * (1.0 + s * 0.65), -s * 4.0);",
          "    } else {",
          "      p = rotYVec(p, s * 4.5) * (1.0 + s * 1.45);",
          "      p.y += sin(idx + uMorph * 6.28) * 0.95 * s;",
          "    }",
          "  }",
          "  vec4 mv = uView * vec4(p, 1.0);",
          "  gl_Position = uProj * mv;",
          "  float dist = max(0.5, -mv.z);",
          "  gl_PointSize = clamp((2.2 + morphActive * 3.4) * uDpr * (2.4 / dist), 1.0, 11.0 * uDpr);",
          "}"
        ].join("\\n");

        var jewelFS = [
          FP,
          "varying float vSpark;",
          "varying float vMat;",
          "uniform float uDim;",
          "void main() {",
          "  vec2 d = gl_PointCoord - 0.5;",
          "  float r2 = dot(d, d);",
          "  if (r2 > 0.25) discard;",
          "  float core = pow(max(0.0001, 1.0 - sqrt(r2) * 2.0), 2.2);",
          "  float m = uDim > 4.5 ? vMat : uDim;",
          "  vec3 c = m < 0.5 ? vec3(0.88, 0.70, 0.28) : (m > 3.5 ? vec3(1.0, 0.72, 0.22) : (m > 1.5 && m < 2.5 ? vec3(0.35, 1.0, 1.0) : vec3(0.95, 0.78, 1.0)));",
          "  float enc = uDim < 0.5 ? 0.55 : 0.75;",
          "  gl_FragColor = vec4(c * enc, core * vSpark * 0.78);",
          "}"
        ].join("\\n");

        // 3. 五重深空天球仪星环 + 花心三环高速浑天仪日冕星轨 (Armillary Sun-Core Rings)
        var ringVS = [
          "precision highp float;",
          "attribute vec3 aRingPos;",
          "uniform mat4 uProj;",
          "uniform mat4 uView;",
          "uniform float uRingIdx;",
          "uniform float uTime;",
          "varying float vDash;",
          "varying float vIsCoreRing;",
          "vec3 rotX(vec3 v, float a) { float c=cos(a),s=sin(a); return vec3(v.x, v.y*c-v.z*s, v.y*s+v.z*c); }",
          "vec3 rotZ(vec3 v, float a) { float c=cos(a),s=sin(a); return vec3(v.x*c-v.y*s, v.x*s+v.y*c, v.z); }",
          "void main() {",
          "  vec3 p = aRingPos;",
          "  vDash = atan(p.z, p.x);",
          "  if (uRingIdx > 19.5) {",
          "    vIsCoreRing = 1.0;",
          "    float ci = uRingIdx - 20.0;",
          "    p = rotX(p, uTime * (1.25 + ci * 0.35) + ci * 1.05);",
          "    p = rotZ(p, -uTime * (0.95 - ci * 0.22) + ci * 0.8);",
          "    p.y += 1.06 + sin(uTime * 2.4) * 0.05;",
          "    gl_Position = uProj * uView * vec4(p, 1.0);",
          "    return;",
          "  }",
          "  vIsCoreRing = 0.0;",
          "  float tilt = 0.28 + uRingIdx * 0.38 + sin(uTime * 0.22 + uRingIdx) * 0.14;",
          "  float dir = mod(uRingIdx, 2.0) < 0.5 ? 1.0 : -1.0;",
          "  p = rotX(p, tilt * dir);",
          "  p = rotZ(p, dir * uTime * (0.20 - uRingIdx * 0.02) + uRingIdx * 0.85);",
          "  gl_Position = uProj * uView * vec4(p, 1.0);",
          "}"
        ].join("\\n");

        var ringFS = [
          FP,
          "varying float vDash;",
          "varying float vIsCoreRing;",
          "uniform float uDim;",
          "uniform float uTime;",
          "void main() {",
          "  float enc = uDim < 0.5 ? 1.0 : 0.45;",
          "  vec3 c = vec3(1.55, 0.92, 2.15);",
          "  if (uDim < 0.5) { c = vec3(0.86, 0.68, 0.26); }",
          "  else if (uDim < 1.5) { c = vec3(1.65, 1.85, 2.18); }",
          "  else if (uDim < 2.5) { c = vec3(0.38, 2.00, 2.22); }",
          "  else if (uDim > 3.5 && uDim < 4.5) { c = vec3(2.18, 1.05, 0.22); }",
          "  else if (uDim > 4.5) { c = vec3(2.12, 1.72, 0.58); }",
          "  if (vIsCoreRing > 0.5) {",
          "    float spark = 0.65 + 0.35 * sin(vDash * 6.0 - uTime * 5.0);",
          "    gl_FragColor = vec4(clamp(c * 1.22 * enc, 0.0, 1.0), (uDim < 0.5 ? 0.78 : 0.95) * spark);",
          "    return;",
          "  }",
          "  float dash = smoothstep(-0.25, 0.25, sin(vDash * 24.0 + uTime * 2.0));",
          "  float baseA = uDim < 0.5 ? 0.26 : (uDim > 1.5 && uDim < 2.5 ? 0.68 : 0.38);",
          "  gl_FragColor = vec4(clamp(c * enc, 0.0, 1.0), baseA * (0.32 + 0.68 * dash));",
          "}"
        ].join("\\n");

        // 3b. 无尽深渊镜面涟漪圣湖与地面星盘法阵着色器 (Sacred Ripple Mirror Lake & Runic Astrolabe Floor)
        var lakeVS = [
          "precision highp float;",
          "attribute vec2 aQuad;",
          "uniform mat4 uProj;",
          "uniform mat4 uView;",
          "varying vec2 vLakeXZ;",
          "void main() {",
          "  vLakeXZ = aQuad * 9.5;",
          "  gl_Position = uProj * uView * vec4(vLakeXZ.x, -1.16, vLakeXZ.y, 1.0);",
          "}"
        ].join("\\n");

        var lakeFS = [
          FP,
          "varying vec2 vLakeXZ;",
          "uniform float uTime;",
          "uniform float uDim;",
          "uniform float uMorph;",
          "uniform float uPulse;",
          "uniform vec3 uCamPos;",
          "void main() {",
          "  float r = length(vLakeXZ);",
          "  if (r > 9.2) discard;",
          "  float camDist = length(vec3(vLakeXZ.x, -1.16, vLakeXZ.y) - uCamPos);",
          "  float nearFade = smoothstep(0.95, 2.25, camDist);",
          "  float horizonFade = exp(-r * 0.34) * smoothstep(9.2, 4.5, r);",
          "  float ang = atan(vLakeXZ.y, vLakeXZ.x);",
          "  float ripple = 0.5 + 0.5 * sin(r * 8.2 - uTime * 2.6 + sin(ang * 6.0 + uTime) * 0.4);",
          "  float rippleLine = pow(max(0.0001, ripple), 7.0);",
          "  float ring1 = exp(-abs(r - 1.25) * 28.0) + exp(-abs(r - 2.15) * 24.0) + exp(-abs(r - 3.25) * 20.0) + exp(-abs(r - 4.55) * 16.0);",
          "  float spokes = exp(-abs(sin(ang * 12.0)) * 26.0 * max(0.35, r)) * smoothstep(0.55, 1.35, r) * smoothstep(5.4, 2.2, r);",
          "  float ticks = exp(-abs(r - 2.15) * 18.0) * smoothstep(0.75, 0.98, sin(ang * 48.0 + uTime * 0.8));",
          "  float reflCaustic = pow(max(0.0001, 0.5 + 0.5 * sin(ang * 11.0 + r * 3.2 - uTime * 1.1)), 3.0) * exp(-r * 0.72);",
          "  float tsunami = 0.0;",
          "  if (uMorph > 0.001) tsunami += exp(-abs(r - uMorph * 5.8) * 6.5) * sin(uMorph * 3.14159) * 1.4;",
          "  if (uPulse > 0.001) tsunami += exp(-abs(r - uPulse * 4.8) * 8.0) * (1.0 - uPulse) * 1.1;",
          "  float pattern = rippleLine * 0.42 + ring1 * 0.85 + spokes * 0.52 + ticks * 0.65 + reflCaustic * 0.55 + tsunami;",
          "  vec3 c = vec3(1.45, 0.72, 2.15);",
          "  vec3 c2 = vec3(0.35, 1.65, 2.15);",
          "  if (uDim < 0.5) { c = vec3(0.28, 0.52, 0.47); c2 = vec3(0.84, 0.66, 0.24); }",
          "  else if (uDim < 1.5) { c = vec3(1.35, 1.55, 1.95); c2 = vec3(0.65, 0.85, 1.25); }",
          "  else if (uDim < 2.5) { c = vec3(0.22, 1.85, 2.15); c2 = vec3(0.18, 0.85, 1.95); }",
          "  else if (uDim > 3.5 && uDim < 4.5) { c = vec3(2.05, 0.72, 0.12); c2 = vec3(2.15, 1.45, 0.28); }",
          "  else if (uDim > 4.5) { c = vec3(1.95, 1.55, 0.45); c2 = vec3(0.35, 1.75, 2.15); }",
          "  vec3 col = mix(c, c2, clamp(ring1 + ticks + tsunami, 0.0, 1.0));",
          "  float enc = uDim < 0.5 ? 1.0 : 0.45;",
          "  float alpha = clamp(pattern * horizonFade * nearFade * (uDim < 0.5 ? 0.48 : 0.76), 0.0, 0.95);",
          "  gl_FragColor = vec4(clamp(col * (0.75 + pattern * 0.55) * enc, 0.0, 1.0), alpha);",
          "}"
        ].join("\\n");

        // 4. 7,200 颗吸积盘喷泉星河 + 近景巨型电影光环散景粒子着色器
        var ptcVS = [
          "precision highp float;",
          "attribute vec4 aPtc;",
          "uniform mat4 uProj;",
          "uniform mat4 uView;",
          "uniform float uTime;",
          "uniform float uDim;",
          "uniform float uMorph;",
          "uniform float uPulse;",
          "uniform float uCharge;",
          "uniform float uDpr;",
          "varying float vTwinkle;",
          "varying float vBokeh;",
          "void main() {",
          "  float isFountain = step(0.55, aPtc.w);",
          "  float spiralSpeed = (0.07 + (1.0 / max(0.35, aPtc.y)) * 0.18) * (1.0 + uCharge * 3.5);",
          "  float ang = aPtc.x + uTime * spiralSpeed;",
          "  float burst = (1.0 - uCharge * 0.55) + sin(uMorph * 3.14159) * 1.45 + sin(uPulse * 3.14159) * 0.35;",
          "  float rad = aPtc.y * burst;",
          "  float y = aPtc.z;",
          "  if (isFountain > 0.5 && aPtc.y < 1.8) {",
          "    float fCycle = fract(aPtc.z * 0.25 + uTime * 0.28 + aPtc.w);",
          "    y = -2.2 + fCycle * 5.8;",
          "    rad = mix(0.18, aPtc.y * 1.25, abs(fCycle - 0.38) * 1.6) * burst;",
          "  } else if (uDim > 3.5 && uDim < 4.5) {",
          "    y = mod(aPtc.z + uTime * (0.42 + aPtc.w * 0.5) + 3.6, 7.2) - 3.6;",
          "  } else {",
          "    y += sin(uTime * (0.7 + aPtc.w) + aPtc.x * 3.0) * 0.32;",
          "  }",
          "  vec3 p = vec3(cos(ang) * rad, y, sin(ang) * rad);",
          "  vec4 mv = uView * vec4(p, 1.0);",
          "  float dist = max(0.42, -mv.z);",
          "  vTwinkle = 0.35 + 0.65 * abs(sin(uTime * (1.4 + aPtc.w * 2.2) + aPtc.x * 5.0));",
          "  vBokeh = smoothstep(2.1, 0.68, dist);",
          "  gl_Position = uProj * mv;",
          "  gl_PointSize = clamp((2.8 + aPtc.w * 12.5) * uDpr * (2.5 / dist), 1.4, 42.0 * uDpr);",
          "}"
        ].join("\\n");

        var ptcFS = [
          FP,
          "varying float vTwinkle;",
          "varying float vBokeh;",
          "uniform float uDim;",
          "void main() {",
          "  vec2 d = gl_PointCoord - 0.5;",
          "  float r2 = dot(d, d);",
          "  if (r2 > 0.25) discard;",
          "  float r = sqrt(r2) * 2.0;",
          "  float core = pow(max(0.0001, 1.0 - r), 2.0);",
          "  float haloRing = exp(-abs(r - 0.74) * 8.5) * 0.52 * vBokeh;",
          "  float soft = core + haloRing;",
          "  float enc = uDim < 0.5 ? 1.0 : 0.55;",
          "  vec3 c = vec3(1.35, 0.88, 1.85);",
          "  float a = soft * vTwinkle * (0.82 - vBokeh * 0.36);",
          "  if (uDim < 0.5) { c = vec3(0.72, 0.56, 0.26); a = soft * vTwinkle * 0.40; }",
          "  else if (uDim < 1.5) { c = vec3(1.35, 1.50, 1.85); }",
          "  else if (uDim < 2.5) { c = vec3(0.35, 1.65, 1.95); }",
          "  else if (uDim > 3.5 && uDim < 4.5) { c = vec3(1.95, 0.85, 0.18); a = soft * vTwinkle * 0.94; }",
          "  else if (uDim > 4.5) { c = vec3(1.85, 1.45, 0.52); }",
          "  gl_FragColor = vec4(clamp(c * enc, 0.0, 1.0), a);",
          "}"
        ].join("\\n");

        // 5. 真 HDR 解码 (* 2.222) 高亮阈值提取 — 仅高于 0.88 的真发光体进入辉光，100% 保持花瓣本体锐利清澈！
        var blurFS = [
          FP,
          "varying vec2 vUv;",
          "uniform sampler2D uTex;",
          "uniform vec2 uDir;",
          "uniform float uBrightPass;",
          "uniform float uDim;",
          "vec3 sampleTap(vec2 uv) {",
          "  vec3 c = texture2D(uTex, uv).rgb;",
          "  if (uBrightPass > 0.5) {",
          "    vec3 hdr = c * (uDim < 0.5 ? 1.0 : 2.2222);",
          "    float lum = max(hdr.r, max(hdr.g, hdr.b));",
          "    float knee = smoothstep(0.98, 1.95, lum);",
          "    return hdr * knee * 0.95;",
          "  }",
          "  return c;",
          "}",
          "void main() {",
          "  vec3 acc = sampleTap(vUv) * 0.227027;",
          "  acc += sampleTap(vUv + uDir * 1.384615) * 0.316216;",
          "  acc += sampleTap(vUv - uDir * 1.384615) * 0.316216;",
          "  acc += sampleTap(vUv + uDir * 3.230769) * 0.070270;",
          "  acc += sampleTap(vUv - uDir * 3.230769) * 0.070270;",
          "  gl_FragColor = vec4(acc, 1.0);",
          "}"
        ].join("\\n");

        // 6. 终极 IMAX 合成：真 HDR 解码 + 12 阶丁达尔体积神光 + 十字变形星芒光刃 + 双重引力透镜冲击波 + ACES S曲线
        var compFS = [
          FP,
          "varying vec2 vUv;",
          "uniform sampler2D uScene;",
          "uniform sampler2D uBloom;",
          "uniform float uDim;",
          "uniform float uMorph;",
          "uniform float uPulse;",
          "uniform float uCharge;",
          "uniform vec2 uCoreUv;",
          "vec3 acesFilm(vec3 x) {",
          "  return clamp((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14), 0.0, 1.0);",
          "}",
          "void main() {",
          "  vec2 toCore = uCoreUv - vUv;",
          "  float distCore = length(toCore);",
          "  vec2 dirCore = distCore > 0.0001 ? (toCore / distCore) : vec2(0.0, 0.0);",
          "  float waveAmp = -uCharge * 0.028 * exp(-distCore * 3.0);",
          "  if (uMorph > 0.001) {",
          "    float front1 = uMorph * 1.05;",
          "    float front2 = max(0.0, uMorph - 0.14) * 1.05;",
          "    waveAmp += exp(-abs(distCore - front1) * 24.0) * sin(uMorph * 3.14159) * 0.046;",
          "    waveAmp -= exp(-abs(distCore - front2) * 30.0) * sin(uMorph * 3.14159) * 0.026;",
          "  }",
          "  if (uPulse > 0.001) {",
          "    float pFront = uPulse * 0.88;",
          "    waveAmp += exp(-abs(distCore - pFront) * 28.0) * (1.0 - uPulse) * 0.028;",
          "  }",
          "  vec2 warpedUv = clamp(vUv - dirCore * waveAmp, vec2(0.002), vec2(0.998));",
          "  vec2 fromCenter = warpedUv - 0.5;",
          "  float ca = (dot(fromCenter, fromCenter) * 0.010 + abs(waveAmp) * 0.55) * (uDim < 0.5 ? 0.0 : 1.0);",
          "  vec3 encBase;",
          "  encBase.r = texture2D(uScene, clamp(warpedUv + fromCenter * ca, vec2(0.001), vec2(0.999))).r;",
          "  encBase.g = texture2D(uScene, warpedUv).g;",
          "  encBase.b = texture2D(uScene, clamp(warpedUv - fromCenter * ca, vec2(0.001), vec2(0.999))).b;",
          "  vec3 baseC = encBase * (uDim < 0.5 ? 1.0 : 2.2222);",
          "  vec3 bloomC = texture2D(uBloom, warpedUv).rgb;",
          "  vec3 godRays = vec3(0.0);",
          "  vec2 marchUv = warpedUv;",
          "  vec2 stepUv = toCore * 0.068;",
          "  float weight = 1.0;",
          "  for (int i = 0; i < 12; i++) {",
          "    marchUv += stepUv;",
          "    godRays += texture2D(uBloom, clamp(marchUv, vec2(0.002), vec2(0.998))).rgb * weight;",
          "    weight *= 0.85;",
          "  }",
          "  godRays *= 0.14 * exp(-distCore * 0.78);",
          "  float flareEnergy = 0.42 + sin(uMorph * 3.14159) * 1.15 + uCharge * 0.95 + (1.0 - uPulse) * step(0.001, uPulse) * 0.65;",
          "  float hMask = exp(-abs(warpedUv.y - uCoreUv.y) * 32.0) * flareEnergy;",
          "  float vMask = exp(-abs(warpedUv.x - uCoreUv.x) * 42.0) * flareEnergy * 0.55;",
          "  vec3 streak = (texture2D(uBloom, clamp(warpedUv + vec2(0.048, 0.0), vec2(0.002), vec2(0.998))).rgb",
          "               + texture2D(uBloom, clamp(warpedUv - vec2(0.048, 0.0), vec2(0.002), vec2(0.998))).rgb",
          "               + texture2D(uBloom, clamp(warpedUv + vec2(0.12, 0.0), vec2(0.002), vec2(0.998))).rgb * 0.6",
          "               + texture2D(uBloom, clamp(warpedUv - vec2(0.12, 0.0), vec2(0.002), vec2(0.998))).rgb * 0.6) * 0.28 * hMask;",
          "  vec3 vStreak = (texture2D(uBloom, clamp(warpedUv + vec2(0.0, 0.055), vec2(0.002), vec2(0.998))).rgb",
          "                + texture2D(uBloom, clamp(warpedUv - vec2(0.0, 0.055), vec2(0.002), vec2(0.998))).rgb) * 0.30 * vMask;",
          "  if (uDim < 0.5) {",
          "    vec3 outLight = clamp(baseC + bloomC * 0.08 + godRays * 0.08, 0.0, 1.0);",
          "    gl_FragColor = vec4(outLight, 1.0);",
          "  } else {",
          "    vec3 hdr = baseC + bloomC * 0.62 + godRays * 0.52 + (streak + vStreak) * 0.65;",
          "    vec3 mapped = acesFilm(hdr * 0.98);",
          "    mapped = pow(max(vec3(0.0), mapped), vec3(1.02));",
          "    gl_FragColor = vec4(mapped, 1.0);",
          "  }",
          "}"
        ].join("\\n");

        var bgProg = linkProg(quadVS, bgFS);
        var petalProg = linkProg(petalVS, petalFS);
        var jewelProg = linkProg(jewelVS, jewelFS);
        var ringProg = linkProg(ringVS, ringFS);
        var lakeProg = linkProg(lakeVS, lakeFS);
        var ptcProg = linkProg(ptcVS, ptcFS);
        var blurProg = linkProg(quadVS, blurFS);
        var compProg = linkProg(quadVS, compFS);
        var allProgs = [bgProg, petalProg, jewelProg, ringProg, lakeProg, ptcProg, blurProg, compProg];
        if (!bgProg || !petalProg || !jewelProg || !ringProg || !lakeProg || !ptcProg || !blurProg || !compProg) {
          for (var dpi = 0; dpi < allProgs.length; dpi++) {
            if (allProgs[dpi]) gl.deleteProgram(allProgs[dpi]);
          }
          return null;
        }

        function cacheLocs(prog, uniformNames, attribNames) {
          var u = {};
          for (var ui = 0; ui < uniformNames.length; ui++) {
            u[uniformNames[ui]] = gl.getUniformLocation(prog, uniformNames[ui]);
          }
          var a = {};
          for (var ai = 0; ai < attribNames.length; ai++) {
            a[attribNames[ai]] = gl.getAttribLocation(prog, attribNames[ai]);
          }
          return { u: u, a: a };
        }
        var bgL = cacheLocs(bgProg, ["uTime", "uDim", "uMorph", "uPulse", "uCharge", "uRes", "uLight"], ["aQuad"]);
        var ringL = cacheLocs(ringProg, ["uProj", "uView", "uDim", "uTime", "uRingIdx"], ["aRingPos"]);
        var petalL = cacheLocs(petalProg, ["uProj", "uView", "uTime", "uDim", "uFromDim", "uToDim", "uMorph", "uMorphMode", "uPulse", "uCharge", "uLightDir", "uCamPos", "uCursorWorld"], ["aPos", "aNorm", "aUv", "aMeta", "aCenter"]);
        var lakeL = cacheLocs(lakeProg, ["uProj", "uView", "uTime", "uDim", "uMorph", "uPulse", "uCamPos"], ["aQuad"]);
        var jewelL = cacheLocs(jewelProg, ["uProj", "uView", "uTime", "uDim", "uMorph", "uMorphMode", "uCharge", "uDpr"], ["aPos", "aUv", "aMeta", "aCenter"]);
        var ptcL = cacheLocs(ptcProg, ["uProj", "uView", "uTime", "uDim", "uMorph", "uPulse", "uCharge", "uDpr"], ["aPtc"]);
        var blurL = cacheLocs(blurProg, ["uTex", "uDim", "uDir", "uBrightPass"], ["aQuad"]);
        var compL = cacheLocs(compProg, ["uScene", "uBloom", "uDim", "uMorph", "uPulse", "uCharge", "uCoreUv"], ["aQuad"]);

        var quadBuf = gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER, quadBuf);
        gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);

        var geom = buildSculptureGeometry();
        function makeStaticBuf(target, data, usage) {
          var b = gl.createBuffer();
          gl.bindBuffer(target, b);
          gl.bufferData(target, data, usage || gl.STATIC_DRAW);
          return b;
        }
        var posBuf = makeStaticBuf(gl.ARRAY_BUFFER, geom.pos);
        var normBuf = makeStaticBuf(gl.ARRAY_BUFFER, geom.norm);
        var uvBuf = makeStaticBuf(gl.ARRAY_BUFFER, geom.uv);
        var metaBuf = makeStaticBuf(gl.ARRAY_BUFFER, geom.meta, gl.DYNAMIC_DRAW);
        var centerBuf = makeStaticBuf(gl.ARRAY_BUFFER, geom.center);
        var idxBuf = makeStaticBuf(gl.ELEMENT_ARRAY_BUFFER, geom.indices);

        // 5 条黄金比例天球仪陀螺测绘星环 + 3 条花心高速浑天仪日冕小星环
        var RING_SEGS = 160;
        var ringRadii = [2.25, 2.66, 3.10, 3.58, 4.12];
        var ringBufs = [];
        for (var rbi = 0; rbi < ringRadii.length; rbi++) {
          var rVerts = new Float32Array(RING_SEGS * 3);
          var radR = ringRadii[rbi];
          for (var rs = 0; rs < RING_SEGS; rs++) {
            var aR = (rs / RING_SEGS) * Math.PI * 2.0;
            rVerts[rs * 3] = Math.cos(aR) * radR;
            rVerts[rs * 3 + 1] = 0.0;
            rVerts[rs * 3 + 2] = Math.sin(aR) * radR;
          }
          ringBufs.push(makeStaticBuf(gl.ARRAY_BUFFER, rVerts));
        }
        var coreRingRadii = [0.30, 0.40, 0.52];
        var coreRingBufs = [];
        for (var cri = 0; cri < coreRingRadii.length; cri++) {
          var crVerts = new Float32Array(RING_SEGS * 3);
          var cRadR = coreRingRadii[cri];
          for (var crs = 0; crs < RING_SEGS; crs++) {
            var caR = (crs / RING_SEGS) * Math.PI * 2.0;
            crVerts[crs * 3] = Math.cos(caR) * cRadR;
            crVerts[crs * 3 + 1] = 0.0;
            crVerts[crs * 3 + 2] = Math.sin(caR) * cRadR;
          }
          coreRingBufs.push(makeStaticBuf(gl.ARRAY_BUFFER, crVerts));
        }

        // 5,400 颗吸积盘星河与景深散景微粒（限制最小安全近距，杜绝贴脸巨斑遮挡）
        var PTC_COUNT = 5400;
        var ptcData = new Float32Array(PTC_COUNT * 4);
        for (var pi2 = 0; pi2 < PTC_COUNT; pi2++) {
          ptcData[pi2 * 4] = Math.random() * Math.PI * 2.0;
          ptcData[pi2 * 4 + 1] = 0.35 + Math.pow(Math.random(), 0.82) * 5.2;
          ptcData[pi2 * 4 + 2] = (Math.random() * 2.0 - 1.0) * 3.2;
          ptcData[pi2 * 4 + 3] = Math.random();
        }
        var ptcBuf = makeStaticBuf(gl.ARRAY_BUFFER, ptcData);

        var sceneFbo = null, bloomFboA = null, bloomFboB = null;
        var fboW = 0, fboH = 0;

        function createFbo(w, h, withDepth) {
          var tex = gl.createTexture();
          gl.bindTexture(gl.TEXTURE_2D, tex);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
          gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, w, h, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);

          var fbo = gl.createFramebuffer();
          gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
          gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, tex, 0);

          var rb = null;
          if (withDepth) {
            rb = gl.createRenderbuffer();
            gl.bindRenderbuffer(gl.RENDERBUFFER, rb);
            gl.renderbufferStorage(gl.RENDERBUFFER, gl.DEPTH_COMPONENT16, w, h);
            gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.RENDERBUFFER, rb);
          }
          var ok = gl.checkFramebufferStatus(gl.FRAMEBUFFER) === gl.FRAMEBUFFER_COMPLETE;
          gl.bindFramebuffer(gl.FRAMEBUFFER, null);
          gl.bindTexture(gl.TEXTURE_2D, null);
          if (withDepth) gl.bindRenderbuffer(gl.RENDERBUFFER, null);
          if (!ok) {
            if (tex) gl.deleteTexture(tex);
            if (rb) gl.deleteRenderbuffer(rb);
            if (fbo) gl.deleteFramebuffer(fbo);
            return null;
          }
          return { fbo: fbo, tex: tex, rb: rb, w: w, h: h };
        }

        function disposeFbo(obj) {
          if (!obj) return;
          if (obj.tex) gl.deleteTexture(obj.tex);
          if (obj.rb) gl.deleteRenderbuffer(obj.rb);
          if (obj.fbo) gl.deleteFramebuffer(obj.fbo);
        }

        function ensureFbos(pixelW, pixelH) {
          if (sceneFbo && fboW === pixelW && fboH === pixelH) return;
          disposeFbo(sceneFbo);
          disposeFbo(bloomFboA);
          disposeFbo(bloomFboB);
          fboW = pixelW;
          fboH = pixelH;
          var bw = Math.max(2, Math.floor(pixelW * 0.5));
          var bh = Math.max(2, Math.floor(pixelH * 0.5));
          sceneFbo = createFbo(pixelW, pixelH, true);
          bloomFboA = createFbo(bw, bh, false);
          bloomFboB = createFbo(bw, bh, false);
          if (!sceneFbo || !bloomFboA || !bloomFboB) {
            disposeFbo(sceneFbo);
            disposeFbo(bloomFboA);
            disposeFbo(bloomFboB);
            sceneFbo = bloomFboA = bloomFboB = null;
          }
        }

        function updateChimeraGpuAttr() {
          var vpp = geom.vertsPerPetal;
          for (var p = 0; p < PETAL_COUNT; p++) {
            var matVal = chimeraCurr[p];
            var start = p * vpp;
            for (var k = 0; k < vpp; k++) {
              geom.meta[(start + k) * 4 + 3] = matVal;
            }
          }
          gl.bindBuffer(gl.ARRAY_BUFFER, metaBuf);
          gl.bufferSubData(gl.ARRAY_BUFFER, 0, geom.meta);
        }

        var projMat = new Float32Array(16);
        var viewMat = new Float32Array(16);
        var activeAttribs = [];

        function setAttrBindings(bindings) {
          var nextMask = {};
          for (var i = 0; i < bindings.length; i++) {
            var b = bindings[i];
            if (b.loc < 0) continue;
            nextMask[b.loc] = true;
            gl.bindBuffer(gl.ARRAY_BUFFER, b.buf);
            gl.enableVertexAttribArray(b.loc);
            gl.vertexAttribPointer(b.loc, b.size, gl.FLOAT, false, 0, 0);
          }
          for (var j = 0; j < activeAttribs.length; j++) {
            var oldLoc = activeAttribs[j];
            if (!nextMask[oldLoc]) {
              gl.disableVertexAttribArray(oldLoc);
            }
          }
          activeAttribs = [];
          for (var k = 0; k < bindings.length; k++) {
            if (bindings[k].loc >= 0) activeAttribs.push(bindings[k].loc);
          }
        }

        function bindQuadLoc(loc) {
          setAttrBindings([{ loc: loc, buf: quadBuf, size: 2 }]);
        }

        var disposed = false;
        function disposeAll() {
          if (disposed) return;
          disposed = true;
          try {
            disposeFbo(sceneFbo);
            disposeFbo(bloomFboA);
            disposeFbo(bloomFboB);
            sceneFbo = bloomFboA = bloomFboB = null;
            var bufs = [quadBuf, posBuf, normBuf, uvBuf, metaBuf, centerBuf, idxBuf, ptcBuf].concat(ringBufs, coreRingBufs);
            for (var bi0 = 0; bi0 < bufs.length; bi0++) {
              if (bufs[bi0]) gl.deleteBuffer(bufs[bi0]);
            }
            for (var pi0 = 0; pi0 < allProgs.length; pi0++) {
              if (allProgs[pi0]) gl.deleteProgram(allProgs[pi0]);
            }
          } catch (e) {}
        }

        return {
          updateChimera: updateChimeraGpuAttr,
          dispose: disposeAll,
          resize: function(pixelW, pixelH) {
            if (disposed || (gl.isContextLost && gl.isContextLost())) return;
            ensureFbos(pixelW, pixelH);
          },
          render: function(tSec, mp, pulseProg, cLevel, curDimKey) {
            if (disposed || (gl.isContextLost && gl.isContextLost())) return;
            var pixelW = canvas.width;
            var pixelH = canvas.height;
            if (pixelW < 2 || pixelH < 2) return;
            ensureFbos(pixelW, pixelH);

            var usePost = Boolean(sceneFbo && bloomFboA && bloomFboB);
            gl.bindFramebuffer(gl.FRAMEBUFFER, usePost ? sceneFbo.fbo : null);
            gl.viewport(0, 0, pixelW, pixelH);
            gl.disable(gl.DEPTH_TEST);
            gl.disable(gl.BLEND);

            var dimCode = DIM_INDEX[curDimKey] !== undefined ? DIM_INDEX[curDimKey] : 3;
            var fromCode = DIM_INDEX[morphState.fromDim] !== undefined ? DIM_INDEX[morphState.fromDim] : dimCode;
            var toCode = DIM_INDEX[morphState.toDim] !== undefined ? DIM_INDEX[morphState.toDim] : dimCode;
            var mVal = morphState.active ? mp : 0.0;

            // Pass 0: 多层 FBM 体积星云 + 星际吸积盘光环背景
            gl.useProgram(bgProg);
            bindQuadLoc(bgL.a.aQuad);
            gl.uniform1f(bgL.u.uTime, tSec);
            gl.uniform1f(bgL.u.uDim, dimCode);
            gl.uniform1f(bgL.u.uMorph, mVal);
            gl.uniform1f(bgL.u.uPulse, pulseProg);
            gl.uniform1f(bgL.u.uCharge, cLevel);
            gl.uniform2f(bgL.u.uRes, pixelW, pixelH);
            gl.uniform2f(bgL.u.uLight, smoothLightX, smoothLightY);
            gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);

            // 黄金全貌微距构图：整朵 88 瓣雕塑巨花完整居中占据 ~76% 屏幕高度，外留呼吸光晕，彻底杜绝近裁切面穿模！
            var scrollRatio = state.zen ? 0.0 : Math.min(1.0, scrollYVal / Math.max(500, vh));
            var aspect = pixelW / Math.max(1, pixelH);
            var portraitFix = aspect < 1.0 ? (1.0 + (1.0 - aspect) * 0.72) : 1.0;
            var craneBreath = (!isDragging && !state.pausedOrbit) ? (Math.sin(tSec * 0.36) * 0.14) : 0.0;
            var morphPunch = morphState.active ? (Math.sin(mp * Math.PI) * 0.18) : 0.0;
            var rawDist = (state.zen ? 4.45 : (4.62 + craneBreath + scrollRatio * 0.85 - morphPunch * 0.25 + cLevel * 0.28)) * portraitFix * userZoom;
            var baseDist = Math.max(3.25, rawDist);
            var effRx = rotX + scrollRatio * 0.34;
            var shiftX = (!state.zen && aspect > 1.15) ? (scrollRatio * 0.42) : 0.0;
            var shiftY = state.zen ? -0.10 : (-0.10 + scrollRatio * 0.16);
            var dynFov = 0.76 + morphPunch * 0.14 + cLevel * 0.08;

            mat4Perspective(projMat, dynFov, aspect, 0.18, 55.0);
            mat4OrbitView(viewMat, effRx, rotY, baseDist, shiftX, shiftY);

            var camX = viewMat[2] * baseDist;
            var camY = viewMat[6] * baseDist;
            var camZ = viewMat[10] * baseDist;
            var lvX = smoothLightX * 1.50 + 0.34;
            var lvY = -smoothLightY * 1.28 + 0.96;
            var lvZ = 1.35;
            var lightWorldX = viewMat[0] * lvX + viewMat[1] * lvY + viewMat[2] * lvZ;
            var lightWorldY = viewMat[4] * lvX + viewMat[5] * lvY + viewMat[6] * lvZ;
            var lightWorldZ = viewMat[8] * lvX + viewMat[9] * lvY + viewMat[10] * lvZ;

            var curVx = pointerNormX * 1.95 * Math.min(1.65, aspect);
            var curVy = -pointerNormY * 1.52;
            var curVz = 0.38;
            var cursorWorldX = viewMat[0] * curVx + viewMat[1] * curVy + viewMat[2] * curVz;
            var cursorWorldY = viewMat[4] * curVx + viewMat[5] * curVy + viewMat[6] * curVz;
            var cursorWorldZ = viewMat[8] * curVx + viewMat[9] * curVy + viewMat[10] * curVz;

            // Pass 1: 五重天球仪陀螺巨环 + 花心三环高速浑天仪日冕星轨
            gl.enable(gl.DEPTH_TEST);
            gl.depthMask(true);
            gl.clear(gl.DEPTH_BUFFER_BIT);
            gl.enable(gl.BLEND);
            gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);

            gl.useProgram(ringProg);
            gl.uniformMatrix4fv(ringL.u.uProj, false, projMat);
            gl.uniformMatrix4fv(ringL.u.uView, false, viewMat);
            gl.uniform1f(ringL.u.uDim, dimCode);
            gl.uniform1f(ringL.u.uTime, tSec);
            for (var rbi2 = 0; rbi2 < ringBufs.length; rbi2++) {
              setAttrBindings([{ loc: ringL.a.aRingPos, buf: ringBufs[rbi2], size: 3 }]);
              gl.uniform1f(ringL.u.uRingIdx, rbi2);
              gl.drawArrays(gl.LINE_LOOP, 0, RING_SEGS);
            }
            for (var cri2 = 0; cri2 < coreRingBufs.length; cri2++) {
              setAttrBindings([{ loc: ringL.a.aRingPos, buf: coreRingBufs[cri2], size: 3 }]);
              gl.uniform1f(ringL.u.uRingIdx, 20.0 + cri2);
              gl.drawArrays(gl.LINE_LOOP, 0, RING_SEGS);
            }

            // Pass 2: 88 瓣不透明纯粹 Z-Buffer 深度遮挡明暗雕塑 (杜绝半透明叠白发灰，每一瓣层次刀锋毕现！)
            gl.disable(gl.BLEND);
            gl.useProgram(petalProg);
            gl.uniformMatrix4fv(petalL.u.uProj, false, projMat);
            gl.uniformMatrix4fv(petalL.u.uView, false, viewMat);
            gl.uniform1f(petalL.u.uTime, tSec);
            gl.uniform1f(petalL.u.uDim, dimCode);
            gl.uniform1f(petalL.u.uFromDim, fromCode);
            gl.uniform1f(petalL.u.uToDim, toCode);
            gl.uniform1f(petalL.u.uMorph, mVal);
            gl.uniform1f(petalL.u.uMorphMode, morphState.modeCode);
            gl.uniform1f(petalL.u.uPulse, pulseProg);
            gl.uniform1f(petalL.u.uCharge, cLevel);
            gl.uniform3f(petalL.u.uLightDir, lightWorldX, lightWorldY, lightWorldZ);
            gl.uniform3f(petalL.u.uCamPos, camX, camY, camZ);
            gl.uniform3f(petalL.u.uCursorWorld, cursorWorldX, cursorWorldY, cursorWorldZ);

            setAttrBindings([
              { loc: petalL.a.aPos, buf: posBuf, size: 3 },
              { loc: petalL.a.aNorm, buf: normBuf, size: 3 },
              { loc: petalL.a.aUv, buf: uvBuf, size: 2 },
              { loc: petalL.a.aMeta, buf: metaBuf, size: 4 },
              { loc: petalL.a.aCenter, buf: centerBuf, size: 3 }
            ]);

            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, idxBuf);
            gl.drawElements(gl.TRIANGLES, geom.indices.length, gl.UNSIGNED_SHORT, 0);

            // Pass 2b: 无尽深渊镜面涟漪圣湖底座 + 两万三千颗花瓣叶缘星钻星座
            gl.enable(gl.BLEND);
            gl.depthMask(false);
            if (dimCode === 0) {
              gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
            } else {
              gl.blendFunc(gl.SRC_ALPHA, gl.ONE);
            }

            gl.useProgram(lakeProg);
            bindQuadLoc(lakeL.a.aQuad);
            gl.uniformMatrix4fv(lakeL.u.uProj, false, projMat);
            gl.uniformMatrix4fv(lakeL.u.uView, false, viewMat);
            gl.uniform1f(lakeL.u.uTime, tSec);
            gl.uniform1f(lakeL.u.uDim, dimCode);
            gl.uniform1f(lakeL.u.uMorph, mVal);
            gl.uniform1f(lakeL.u.uPulse, pulseProg);
            gl.uniform3f(lakeL.u.uCamPos, camX, camY, camZ);
            gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);

            gl.useProgram(jewelProg);
            gl.uniformMatrix4fv(jewelL.u.uProj, false, projMat);
            gl.uniformMatrix4fv(jewelL.u.uView, false, viewMat);
            gl.uniform1f(jewelL.u.uTime, tSec);
            gl.uniform1f(jewelL.u.uDim, dimCode);
            gl.uniform1f(jewelL.u.uMorph, mVal);
            gl.uniform1f(jewelL.u.uMorphMode, morphState.modeCode);
            gl.uniform1f(jewelL.u.uCharge, cLevel);
            gl.uniform1f(jewelL.u.uDpr, dpr);
            setAttrBindings([
              { loc: jewelL.a.aPos, buf: posBuf, size: 3 },
              { loc: jewelL.a.aUv, buf: uvBuf, size: 2 },
              { loc: jewelL.a.aMeta, buf: metaBuf, size: 4 },
              { loc: jewelL.a.aCenter, buf: centerBuf, size: 3 }
            ]);
            gl.drawArrays(gl.POINTS, 0, geom.totalVerts);

            // Pass 3: 5,400 颗吸积盘喷泉星河与近景巨型电影散景粒子
            gl.useProgram(ptcProg);
            gl.uniformMatrix4fv(ptcL.u.uProj, false, projMat);
            gl.uniformMatrix4fv(ptcL.u.uView, false, viewMat);
            gl.uniform1f(ptcL.u.uTime, tSec);
            gl.uniform1f(ptcL.u.uDim, dimCode);
            gl.uniform1f(ptcL.u.uMorph, mVal);
            gl.uniform1f(ptcL.u.uPulse, pulseProg);
            gl.uniform1f(ptcL.u.uCharge, cLevel);
            gl.uniform1f(ptcL.u.uDpr, dpr);
            setAttrBindings([{ loc: ptcL.a.aPtc, buf: ptcBuf, size: 4 }]);
            gl.drawArrays(gl.POINTS, 0, PTC_COUNT);
            gl.depthMask(true);

            if (!usePost) return;

            // Pass 4..9: 真 HDR 高亮解码与三阶宽域金字塔高斯辉光扩散
            gl.disable(gl.DEPTH_TEST);
            gl.disable(gl.BLEND);
            gl.useProgram(blurProg);
            bindQuadLoc(blurL.a.aQuad);
            gl.activeTexture(gl.TEXTURE0);
            gl.uniform1i(blurL.u.uTex, 0);
            gl.uniform1f(blurL.u.uDim, dimCode);

            gl.bindFramebuffer(gl.FRAMEBUFFER, bloomFboA.fbo);
            gl.viewport(0, 0, bloomFboA.w, bloomFboA.h);
            gl.bindTexture(gl.TEXTURE_2D, sceneFbo.tex);
            gl.uniform2f(blurL.u.uDir, 1.25 / bloomFboA.w, 0.0);
            gl.uniform1f(blurL.u.uBrightPass, 1.0);
            gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);

            gl.bindFramebuffer(gl.FRAMEBUFFER, bloomFboB.fbo);
            gl.bindTexture(gl.TEXTURE_2D, bloomFboA.tex);
            gl.uniform2f(blurL.u.uDir, 0.0, 1.25 / bloomFboB.h);
            gl.uniform1f(blurL.u.uBrightPass, 0.0);
            gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);

            var radii = [2.8, 5.8];
            for (var bi = 0; bi < radii.length; bi++) {
              var radStep = radii[bi];
              gl.bindFramebuffer(gl.FRAMEBUFFER, bloomFboA.fbo);
              gl.bindTexture(gl.TEXTURE_2D, bloomFboB.tex);
              gl.uniform2f(blurL.u.uDir, radStep / bloomFboA.w, 0.0);
              gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);

              gl.bindFramebuffer(gl.FRAMEBUFFER, bloomFboB.fbo);
              gl.bindTexture(gl.TEXTURE_2D, bloomFboA.tex);
              gl.uniform2f(blurL.u.uDir, 0.0, radStep / bloomFboB.h);
              gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
            }

            // 终极 IMAX 合成：真 HDR 还原 + 12 阶丁达尔体积神光 + 十字变形星芒光刃 + 双重引力透镜冲击波 + ACES
            var coreUv = projectPointToUv(0.0, 1.06, 0.0, viewMat, projMat);
            gl.bindFramebuffer(gl.FRAMEBUFFER, null);
            gl.viewport(0, 0, pixelW, pixelH);
            gl.useProgram(compProg);
            bindQuadLoc(compL.a.aQuad);
            gl.activeTexture(gl.TEXTURE0);
            gl.bindTexture(gl.TEXTURE_2D, sceneFbo.tex);
            gl.uniform1i(compL.u.uScene, 0);
            gl.activeTexture(gl.TEXTURE1);
            gl.bindTexture(gl.TEXTURE_2D, bloomFboB.tex);
            gl.uniform1i(compL.u.uBloom, 1);
            gl.uniform1f(compL.u.uDim, dimCode);
            gl.uniform1f(compL.u.uMorph, mVal);
            gl.uniform1f(compL.u.uPulse, pulseProg);
            gl.uniform1f(compL.u.uCharge, cLevel);
            gl.uniform2f(compL.u.uCoreUv, coreUv[0], coreUv[1]);
            gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
            gl.activeTexture(gl.TEXTURE0);
          }
        };
      }

      // =========================================================================
      // 引擎 B：无 WebGL 环境下的全视口巨幕 2D Canvas 自动兜底渲染器
      // =========================================================================
      var ctx2d = null;
      var fbPetals = [];
      for (var fpi = 0; fpi < PETAL_COUNT; fpi++) {
        var fFrac = fpi / (PETAL_COUNT - 1);
        fbPetals.push({
          idx: fpi,
          frac: fFrac,
          theta: fpi * GOLDEN_ANGLE,
          pitch: 0.20 + fFrac * 1.24,
          len: 95 + fFrac * 245,
          wid: 28 + Math.sin(fFrac * Math.PI * 0.85 + 0.25) * 56,
          curl: 0.22 + fFrac * 0.48
        });
      }

      function renderFallback2D(tSec, mp, curDimKey) {
        if (!ctx2d) return;
        var pal = PALETTES[curDimKey] || PALETTES.prism;
        var bgGrad = ctx2d.createLinearGradient(0, 0, 0, vh);
        bgGrad.addColorStop(0, pal.bgTop);
        bgGrad.addColorStop(1, pal.bgBot);
        ctx2d.fillStyle = bgGrad;
        ctx2d.fillRect(0, 0, vw, vh);

        var cx = vw * 0.5;
        var cy = vh * 0.5;
        var scale = (Math.min(vw, vh) / 315) / userZoom;
        var haloGrad = ctx2d.createRadialGradient(cx, cy, 12, cx, cy, Math.min(vw, vh) * 0.72);
        haloGrad.addColorStop(0, pal.halo);
        haloGrad.addColorStop(1, "rgba(0,0,0,0)");
        ctx2d.fillStyle = haloGrad;
        ctx2d.fillRect(0, 0, vw, vh);

        var items = [];
        var mSin = morphState.active ? Math.sin(mp * Math.PI) : 0;
        for (var i = 0; i < fbPetals.length; i++) {
          var p = fbPetals[i];
          var th = p.theta + mSin * 3.4;
          var pt = p.pitch + Math.sin(tSec * 1.3) * 0.05;
          var rScale = (morphState.active && morphState.mode === "singularity"
            ? (mp < 0.5 ? (1 - mp * 1.92) : ((mp - 0.5) * 2.2))
            : (1 + mSin * 0.42)) * (1 - chargeLevel * 0.45);
          var L = p.len * Math.max(0.06, rScale);
          var W = p.wid * Math.max(0.06, rScale);
          var sinP = Math.sin(pt), cosP = Math.cos(pt);
          var dx = Math.cos(th) * sinP, dy = -cosP, dz = Math.sin(th) * sinP;
          var sx = -Math.sin(th), sz = Math.cos(th);
          function p3(x, y, z) {
            var cyR = Math.cos(rotY), syR = Math.sin(rotY);
            var x1 = x * cyR + z * syR, z1 = -x * syR + z * cyR;
            var cxR = Math.cos(rotX), sxR = Math.sin(rotX);
            var y2 = y * cxR - z1 * sxR, z2 = y * sxR + z1 * cxR;
            var persp = 680 / Math.max(160, 680 + z2);
            return { x: cx + x1 * persp * scale, y: cy + y2 * persp * scale, z: z2 };
          }
          var b = p3(dx * 10, dy * 10, dz * 10);
          var ml = p3(dx * L * 0.55 + sx * W, dy * L * 0.55, dz * L * 0.55 + sz * W);
          var mr = p3(dx * L * 0.55 - sx * W, dy * L * 0.55, dz * L * 0.55 - sz * W);
          var tp = p3(dx * L, dy * L + p.curl * 28, dz * L);
          items.push({ p: p, z: (b.z + tp.z) * 0.5, b: b, ml: ml, mr: mr, tp: tp });
        }
        items.sort(function(a, b2) { return b2.z - a.z; });
        for (var k = 0; k < items.length; k++) {
          var it = items[k];
          var subKey = CHIMERA_SUB_KEYS[chimeraCurr[it.p.idx] % 5];
          var pPal = pal.chimera ? (PALETTES[subKey] || pal) : pal;
          ctx2d.beginPath();
          ctx2d.moveTo(it.b.x, it.b.y);
          ctx2d.quadraticCurveTo(it.ml.x, it.ml.y, it.tp.x, it.tp.y);
          ctx2d.quadraticCurveTo(it.mr.x, it.mr.y, it.b.x, it.b.y);
          ctx2d.closePath();
          var g = ctx2d.createLinearGradient(it.b.x, it.b.y, it.tp.x, it.tp.y);
          g.addColorStop(0, "rgba(" + pPal.petalBase.join(",") + ",0.86)");
          g.addColorStop(1, "rgba(" + pPal.petalTip.join(",") + ",0.9)");
          ctx2d.fillStyle = g;
          if (!pPal.wireframe) ctx2d.fill();
          ctx2d.strokeStyle = "rgba(" + pPal.petalRim.join(",") + ",0.82)";
          ctx2d.lineWidth = 1.1;
          ctx2d.stroke();
        }
      }

      var contextLost = false;
      function attachCanvasContextHandlers(cv) {
        if (!cv || cv._floraCtxBound) return;
        cv._floraCtxBound = true;
        cv.addEventListener("webglcontextlost", function(e) {
          e.preventDefault();
          contextLost = true;
          stopFloraLoop();
          if (glEngine && glEngine.dispose) glEngine.dispose();
          glEngine = null;
        }, false);
        cv.addEventListener("webglcontextrestored", function() {
          contextLost = false;
          if (state.theme === "flora") {
            ensureRenderBackend();
            resizeFloraCanvas();
            startFloraLoop();
          }
        }, false);
      }

      function disposeRenderBackend() {
        if (glEngine) {
          if (glEngine.dispose) glEngine.dispose();
          glEngine = null;
        }
        ctx2d = null;
        contextLost = false;
        // 替换 Canvas 元素以促发浏览器立即回收旧 WebGL 显存，且避免重复切回时遇到已丢弃的旧 Context
        if (canvas && canvas.parentNode) {
          var fresh = document.createElement("canvas");
          fresh.id = "floraBgCanvas";
          canvas.parentNode.replaceChild(fresh, canvas);
          canvas = fresh;
        }
      }

      function ensureRenderBackend() {
        if (contextLost || glEngine || ctx2d || !canvas) return;
        attachCanvasContextHandlers(canvas);
        glEngine = initWebGLPipeline();
        if (!glEngine) {
          ctx2d = canvas.getContext("2d");
        }
      }

      function resizeFloraCanvas() {
        if (!canvas) return;
        ensureRenderBackend();
        vw = window.innerWidth || 1280;
        vh = window.innerHeight || 800;
        dpr = Math.min(window.devicePixelRatio || 1, glEngine ? 2.0 : 1.5);
        var pw = Math.max(2, Math.floor(vw * dpr));
        var ph = Math.max(2, Math.floor(vh * dpr));
        canvas.width = pw;
        canvas.height = ph;
        if (glEngine) {
          glEngine.resize(pw, ph);
        } else if (ctx2d) {
          ctx2d.setTransform(dpr, 0, 0, dpr, 0, 0);
        }
      }

      function shuffleChimeraMaterials() {
        for (var i = 0; i < PETAL_COUNT; i++) {
          chimeraNext[i] = Math.floor(Math.random() * 5);
        }
      }

      function commitChimeraSwap() {
        for (var i = 0; i < PETAL_COUNT; i++) {
          chimeraCurr[i] = chimeraNext[i];
        }
        if (glEngine) glEngine.updateChimera();
      }

      function renderFloraFrame(nowMs) {
        if (!running) return;
        if (document.hidden || isAnyModalOpen()) {
          rafId = requestAnimationFrame(renderFloraFrame);
          return;
        }
        var tSec = nowMs * 0.001;
        var mp = 0;
        var curDimKey = state.dim;
        if (morphState.active) {
          mp = (nowMs - morphState.startMs) / morphState.durationMs;
          if (mp >= 1) {
            mp = 0;
            morphState.active = false;
            if (!morphState.swappedChimera) {
              commitChimeraSwap();
              morphState.swappedChimera = true;
            }
          } else if (mp >= 0.5 && !morphState.swappedChimera) {
            commitChimeraSwap();
            morphState.swappedChimera = true;
          }
          curDimKey = (morphState.active && mp < 0.5) ? morphState.fromDim : morphState.toDim;
        }

        // 长按奇点蓄力坍缩演进
        if (isHoldingCharge && dragMovedPx < 10) {
          var heldMs = nowMs - holdStartMs;
          if (heldMs > 160) {
            var targetC = Math.min(1.0, (heldMs - 160) / 1150);
            chargeLevel += (targetC - chargeLevel) * 0.14;
            modulateChargeAudio(chargeLevel);
          }
        } else if (chargeLevel > 0.001) {
          chargeLevel *= 0.78;
          if (chargeLevel < 0.002) chargeLevel = 0.0;
        }

        // 影院级阻尼微震屏 (超新星爆发 / 奇点蓄力释放时产生物理冲击感)
        if (stageDom) {
          if (shakeAmp > 0.15 || chargeLevel > 0.15) {
            var totShake = shakeAmp + chargeLevel * 2.8;
            var sx = (Math.sin(nowMs * 0.095) * 0.65 + Math.cos(nowMs * 0.14) * 0.35) * totShake;
            var sy = (Math.cos(nowMs * 0.115) * 0.65 + Math.sin(nowMs * 0.16) * 0.35) * totShake;
            stageDom.style.transform = "translate3d(" + sx.toFixed(1) + "px," + sy.toFixed(1) + "px,0) scale(1.018)";
            shakeAmp *= 0.88;
            if (shakeAmp < 0.15) shakeAmp = 0.0;
          } else if (stageDom.style.transform) {
            stageDom.style.transform = "";
          }
        }

        var pulseProg = 0.0;
        if (pulseState.active) {
          pulseProg = (nowMs - pulseState.startMs) / pulseState.durationMs;
          if (pulseProg >= 1.0) {
            pulseProg = 0.0;
            pulseState.active = false;
          }
        }

        smoothLightX += (pointerNormX - smoothLightX) * 0.085;
        smoothLightY += (pointerNormY - smoothLightY) * 0.085;
        userZoom += (targetZoom - userZoom) * 0.1;

        var kwEl = document.getElementById("floraKineticWord");
        if (kwEl && !kwEl.classList.contains("burst")) {
          kwEl.style.transform = "translate3d(" + (-smoothLightX * 22).toFixed(1) + "px," + (-smoothLightY * 14).toFixed(1) + "px,0)";
        }

        if (!isDragging) {
          rotY += velY + (state.pausedOrbit ? 0 : (0.0042 + chargeLevel * 0.025));
          rotX = Math.max(-0.42, Math.min(1.28, rotX + velX));
          velY *= 0.93;
          velX *= 0.91;
          if (Math.abs(velX) < 0.0002 && !state.pausedOrbit) {
            var desiredRx = 0.44 + Math.sin(tSec * 0.34) * 0.12 + pointerNormY * 0.14;
            rotX += (desiredRx - rotX) * 0.035;
          }
        }

        if (glEngine) {
          glEngine.render(tSec, mp, pulseProg, chargeLevel, curDimKey);
        } else {
          renderFallback2D(tSec, mp, curDimKey);
        }

        rafId = requestAnimationFrame(renderFloraFrame);
      }

      function startFloraLoop() {
        if (running) return;
        resizeFloraCanvas();
        running = true;
        rafId = requestAnimationFrame(renderFloraFrame);
      }

      function stopFloraLoop() {
        running = false;
        if (rafId) {
          cancelAnimationFrame(rafId);
          rafId = 0;
        }
      }

      function syncFloraDomState(withScramble) {
        var root = document.documentElement;
        root.setAttribute("data-theme", state.theme);
        root.setAttribute("data-flora-dim", state.dim);
        if (!(state.theme === "flora" && state.zen)) {
          state.zen = false;
          root.classList.remove("flora-zen-active");
        }
        window.__PORTAL_FLORA_PALETTE__ = state.theme === "flora"
          ? (PALETTES[state.dim] || PALETTES.prism)
          : PALETTES.classic;

        var topBtnText = document.getElementById("themeSwitchText");
        if (topBtnText) {
          topBtnText.textContent = state.theme === "flora" ? "切回: 经典原版" : "切换: 千面之花";
        }
        var meta = DIM_MAP[state.dim] || DIMS[3];
        var numEl = document.getElementById("floraWallNum");
        var codeEl = document.getElementById("floraWallCode");
        var titleEl = document.getElementById("floraWallTitle");
        var descEl = document.getElementById("floraWallDesc");
        if (numEl) numEl.textContent = meta.num;
        if (withScramble) {
          scrambleText(codeEl, meta.code);
          triggerKineticWordBurst(meta.en);
        } else {
          if (codeEl) codeEl.textContent = meta.code;
          var kw0 = document.getElementById("floraKineticWord");
          if (kw0) kw0.textContent = meta.en;
        }
        if (titleEl) titleEl.textContent = meta.name;
        if (descEl) descEl.textContent = meta.poetic;

        var dimBtns = document.querySelectorAll("[data-flora-dim-btn]");
        for (var i = 0; i < dimBtns.length; i++) {
          var b = dimBtns[i];
          b.classList.toggle("active", b.getAttribute("data-flora-dim-btn") === state.dim);
        }

        var sndBtn = document.getElementById("floraSoundBtn");
        var sndLbl = document.getElementById("floraSoundLabel");
        if (sndBtn) sndBtn.classList.toggle("sound-on", state.sound);
        if (sndLbl) sndLbl.textContent = state.sound ? "声景开" : "静音";

        var zenBtn = document.getElementById("floraZenBtn");
        var zenLbl = document.getElementById("floraZenLabel");
        if (zenBtn) zenBtn.classList.toggle("zen-on", state.zen);
        if (zenLbl) zenLbl.textContent = state.zen ? "退赏花" : "赏花";

        syncAmbientDrone();

        if (state.theme === "flora") {
          startFloraLoop();
        } else {
          stopFloraLoop();
          disposeRenderBackend();
        }
      }

      function triggerMorphTransition(fromKey, toKey, forceSupernova, powerBoost) {
        var picked = forceSupernova ? MORPH_MODES[0] : nextMorphMode();
        morphState.active = true;
        morphState.mode = picked.id;
        morphState.modeCode = picked.code;
        morphState.fromDim = fromKey;
        morphState.toDim = toKey;
        morphState.startMs = performance.now();
        morphState.durationMs = 1950;
        morphState.swappedChimera = false;
        shakeAmp = Math.max(shakeAmp, (powerBoost || 1.0) * 9.5);
        showMorphBadge(picked.label);
        playMorphChord(toKey, picked.id, powerBoost || 1.0);
      }

      window.PortalFlora = {
        getState: function() { return state; },
        toggleTheme: function() {
          this.setTheme(state.theme === "flora" ? "classic" : "flora");
        },
        setTheme: function(nextTheme) {
          var norm = nextTheme === "flora" ? "flora" : "classic";
          if (norm === state.theme) return;
          state.theme = norm;
          if (norm !== "flora") state.zen = false;
          syncFloraDomState(norm === "flora");
          if (norm === "flora") {
            targetZoom = 1.0;
            if (typeof window.scrollTo === "function") {
              try { window.scrollTo({ top: 0, behavior: "smooth" }); } catch (e) { window.scrollTo(0, 0); }
            }
            triggerMorphTransition(state.dim, state.dim, true, 1.15);
          } else {
            playLeicaClick(0.85);
          }
          persistPrefsDebounced();
        },
        setDimension: function(dimKey) {
          if (!DIM_MAP[dimKey]) return;
          var prev = state.dim;
          state.dim = dimKey;
          if (state.theme !== "flora") state.theme = "flora";
          if (dimKey === "chimera") shuffleChimeraMaterials();
          syncFloraDomState(true);
          triggerMorphTransition(prev, dimKey, false, 1.05);
          persistPrefsDebounced();
        },
        triggerShuffle: function() {
          if (state.theme !== "flora") return;
          shuffleChimeraMaterials();
          triggerKineticWordBurst((DIM_MAP[state.dim] || DIMS[3]).en);
          triggerMorphTransition(state.dim, state.dim, false, 1.2);
          playLeicaClick(1.15);
        },
        toggleSound: function() {
          state.sound = !state.sound;
          syncFloraDomState(false);
          if (state.sound) {
            ensureAudio();
            syncAmbientDrone();
            playLeicaClick(1.25);
            playMorphChord(state.dim, "orbital", 1.0);
          }
          persistPrefsDebounced();
        },
        toggleZen: function() {
          if (state.theme !== "flora") return;
          state.zen = !state.zen;
          if (!state.zen) targetZoom = 1.0;
          document.documentElement.classList.toggle("flora-zen-active", state.zen);
          syncFloraDomState(false);
          playLeicaClick(state.zen ? 1.18 : 0.92);
        },
        zoomStep: function(delta) {
          if (state.theme !== "flora") return;
          targetZoom = Math.max(0.72, Math.min(1.55, targetZoom + Number(delta || 0)));
          playLeicaClick(delta < 0 ? 1.15 : 0.92);
        },
        scrollToConsole: function() {
          var el = document.getElementById("gatewayConsole");
          if (el && typeof el.scrollIntoView === "function") {
            el.scrollIntoView({ behavior: "smooth", block: "start" });
          } else if (typeof window.scrollTo === "function") {
            window.scrollTo(0, vh);
          }
          playLeicaClick(1.05);
        },
        scrollToHero: function() {
          if (typeof window.scrollTo === "function") {
            try { window.scrollTo({ top: 0, behavior: "smooth" }); } catch (e) { window.scrollTo(0, 0); }
          }
          playLeicaClick(1.12);
        }
      };

      // --- 首屏巨幕全屏 360° 拖拽、长按奇点蓄力震屏超新星、单击冲击波、双击风暴与快捷键 ---
      function isInteractiveTarget(t) {
        if (!t || !t.closest) return false;
        return Boolean(t.closest("a, button, input, select, textarea, .flora-quick-strip, .flora-scroll-cue, .flora-dock"));
      }

      function onDragStart(clientX, clientY, target) {
        if (state.theme !== "flora") return;
        if (!state.zen && isInteractiveTarget(target)) return;
        isDragging = true;
        isHoldingCharge = true;
        holdStartMs = performance.now();
        dragMovedPx = 0;
        dragLastX = clientX;
        dragLastY = clientY;
        velX = 0;
        velY = 0;
        markUserInteracted();
      }

      function onDragMove(clientX, clientY) {
        if (!vw || !vh) return;
        pointerNormX = (clientX / vw) * 2 - 1;
        pointerNormY = (clientY / vh) * 2 - 1;
        if (!isDragging || state.theme !== "flora") return;
        var dx = clientX - dragLastX;
        var dy = clientY - dragLastY;
        dragMovedPx += Math.abs(dx) + Math.abs(dy);
        if (dragMovedPx >= 10) isHoldingCharge = false;
        dragLastX = clientX;
        dragLastY = clientY;
        velY = dx * 0.0068;
        velX = dy * 0.0052;
        rotY += velY;
        rotX = Math.max(-0.42, Math.min(1.28, rotX + velX));
      }

      function onDragEnd() {
        if (isDragging && state.theme === "flora") {
          if (chargeLevel > 0.22 && dragMovedPx < 10) {
            // 松手释放奇点蓄力超新星震屏爆发！
            var boost = 1.0 + chargeLevel * 0.45;
            chargeLevel = 0.0;
            shuffleChimeraMaterials();
            triggerKineticWordBurst((DIM_MAP[state.dim] || DIMS[3]).en);
            triggerMorphTransition(state.dim, state.dim, true, boost);
          } else if (dragMovedPx < 7) {
            triggerClickShockwave(1.0);
          }
        }
        isDragging = false;
        isHoldingCharge = false;
      }

      window.addEventListener("resize", function() {
        if (state.theme === "flora") resizeFloraCanvas();
      });
      window.addEventListener("scroll", function() {
        scrollYVal = window.scrollY || window.pageYOffset || 0;
      }, { passive: true });
      window.addEventListener("mousemove", function(e) {
        onDragMove(e.clientX, e.clientY);
      }, { passive: true });
      window.addEventListener("mouseup", onDragEnd);

      var heroEl = document.getElementById("floraHeroScreen");
      var stageEl = document.getElementById("floraStage");
      var dragTargets = [heroEl, stageEl];
      for (var dti = 0; dti < dragTargets.length; dti++) {
        var dt = dragTargets[dti];
        if (!dt) continue;
        dt.addEventListener("mousedown", function(e) {
          onDragStart(e.clientX, e.clientY, e.target);
        });
        dt.addEventListener("dblclick", function(e) {
          if (state.theme !== "flora" || isInteractiveTarget(e.target)) return;
          markUserInteracted();
          window.PortalFlora.triggerShuffle();
        });
        dt.addEventListener("touchstart", function(e) {
          if (!e.touches || e.touches.length === 0) return;
          onDragStart(e.touches[0].clientX, e.touches[0].clientY, e.target);
        }, { passive: true });
        dt.addEventListener("touchmove", function(e) {
          if (!isDragging || !e.touches || e.touches.length === 0) return;
          onDragMove(e.touches[0].clientX, e.touches[0].clientY);
        }, { passive: true });
      }
      window.addEventListener("touchend", onDragEnd);

      window.addEventListener("wheel", function(e) {
        if (state.theme !== "flora") return;
        if (state.zen || e.altKey || e.ctrlKey) {
          e.preventDefault();
          targetZoom = Math.max(0.72, Math.min(1.55, targetZoom + (e.deltaY > 0 ? 0.08 : -0.08)));
        }
      }, { passive: false });

      document.addEventListener("visibilitychange", function() {
        syncAmbientDrone();
      });

      document.addEventListener("keydown", function(e) {
        if (state.theme !== "flora") return;
        var tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : "";
        if (tag === "input" || tag === "textarea" || tag === "select" || isAnyModalOpen()) return;
        var k = e.key;
        if (k >= "1" && k <= "6") {
          var idx = parseInt(k, 10) - 1;
          if (DIMS[idx]) window.PortalFlora.setDimension(DIMS[idx].key);
        } else if (k === "r" || k === "R") {
          window.PortalFlora.triggerShuffle();
        } else if (k === "m" || k === "M") {
          window.PortalFlora.toggleSound();
        } else if (k === "h" || k === "H") {
          window.PortalFlora.toggleZen();
        } else if (k === " " && state.zen) {
          e.preventDefault();
          state.pausedOrbit = !state.pausedOrbit;
        } else if (k === "Escape" && state.zen) {
          window.PortalFlora.toggleZen();
        }
      });

      syncFloraDomState(false);
    })();
  `;
}

function fnv1aHex32(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

const _FLORA_ASSET_CSS = buildFloraAssetCss();
const _FLORA_ASSET_JS = buildFloraRuntimeScript(null);
const FLORA_ASSET_VERSION = fnv1aHex32(_FLORA_ASSET_CSS + "\n/*--*/\n" + _FLORA_ASSET_JS);

function buildFloraLoaderStubScript(initialPref, assetVersion = FLORA_ASSET_VERSION) {
  const bootObj = {
    theme: initialPref?.theme === "flora" ? "flora" : "classic",
    dim: initialPref?.dim || "prism",
    sound: Boolean(initialPref?.sound)
  };
  const cssUrl = `/assets/flora.css?v=${encodeURIComponent(assetVersion)}`;
  const jsUrl = `/assets/flora.js?v=${encodeURIComponent(assetVersion)}`;
  return `
    window.__PORTAL_FLORA_BOOT__ = ${safeJsonForScript(bootObj)};
    (function setupFloraLazyProxy() {
      if (window.PortalFlora) return;
      var loadingPromise = null;
      function loadFloraBundle() {
        if (window.PortalFlora && !window.PortalFlora.__isLazyStub) {
          return Promise.resolve(window.PortalFlora);
        }
        if (loadingPromise) return loadingPromise;
        loadingPromise = new Promise(function(resolve, reject) {
          var cssReady = new Promise(function(resCss) {
            if (document.getElementById("floraThemeCssLink")) { resCss(); return; }
            var link = document.createElement("link");
            link.id = "floraThemeCssLink";
            link.rel = "stylesheet";
            link.href = ${safeJsonForScript(cssUrl)};
            link.onload = function() { resCss(); };
            link.onerror = function() { resCss(); };
            document.head.appendChild(link);
          });
          var jsReady = new Promise(function(resJs, rejJs) {
            if (document.getElementById("floraRuntimeScriptTag")) { resJs(); return; }
            var sc = document.createElement("script");
            sc.id = "floraRuntimeScriptTag";
            sc.src = ${safeJsonForScript(jsUrl)};
            sc.onload = function() { resJs(); };
            sc.onerror = function() { rejJs(new Error("Flora script load failed")); };
            document.body.appendChild(sc);
          });
          Promise.all([cssReady, jsReady]).then(function() {
            if (window.PortalFlora && !window.PortalFlora.__isLazyStub) {
              resolve(window.PortalFlora);
            } else {
              reject(new Error("Flora engine unavailable"));
            }
          }, reject);
        }).catch(function(err) {
          loadingPromise = null;
          if (typeof showToastMsg === "function") {
            showToastMsg("千面之花渲染引擎加载失败，请重试", true);
          }
          throw err;
        });
        return loadingPromise;
      }
      function invokeWhenReady(method, args) {
        var btnText = document.getElementById("themeSwitchText");
        var prevText = btnText ? btnText.textContent : "";
        if (btnText && (method === "toggleTheme" || method === "setTheme")) {
          btnText.textContent = "载入千面引擎...";
        }
        loadFloraBundle().then(function(api) {
          if (api && typeof api[method] === "function") {
            api[method].apply(api, args || []);
          }
        }).catch(function() {
          if (btnText && prevText) btnText.textContent = prevText;
        });
      }
      window.PortalFlora = {
        __isLazyStub: true,
        getState: function() { return window.__PORTAL_FLORA_BOOT__; },
        toggleTheme: function() { invokeWhenReady("toggleTheme", []); },
        setTheme: function(t) { invokeWhenReady("setTheme", [t]); },
        setDimension: function(d) { invokeWhenReady("setDimension", [d]); },
        triggerShuffle: function() { invokeWhenReady("triggerShuffle", []); },
        toggleSound: function() { invokeWhenReady("toggleSound", []); },
        toggleZen: function() { invokeWhenReady("toggleZen", []); },
        zoomStep: function(delta) { invokeWhenReady("zoomStep", [delta]); },
        scrollToConsole: function() { invokeWhenReady("scrollToConsole", []); },
        scrollToHero: function() { invokeWhenReady("scrollToHero", []); }
      };
    })();
  `;
}

function getFloraAssetCss() {
  return _FLORA_ASSET_CSS;
}

function getFloraAssetJs() {
  return _FLORA_ASSET_JS;
}

export {
  FLORA_DIM_META,
  FLORA_ASSET_VERSION,
  buildFloraBaseCss,
  buildFloraAssetCss,
  buildFloraThemeCss,
  buildFloraHudHtml,
  buildFloraRuntimeScript,
  buildFloraLoaderStubScript,
  getFloraAssetCss,
  getFloraAssetJs
};
