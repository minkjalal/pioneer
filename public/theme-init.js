(function (global) {
  'use strict';

  const STORAGE_KEY = 'pioneer_appearance_v1';

  const DARK_PRESETS = [
    { name: 'Default Dark', bg: '#070708', fg: '#FFFFFF', accent: '#2F71E3' },
    { name: 'Legacy Dark', bg: '#0D0E11', fg: '#F4F4F5', accent: '#3B82F6' },
    { name: 'Catppuccin', bg: '#1E1E2E', fg: '#CDD6F4', accent: '#CBA6F7' },
    { name: 'Dracula', bg: '#282A36', fg: '#F8F8F2', accent: '#BD93F9' },
    { name: 'Everforest', bg: '#2D353B', fg: '#D3C6AA', accent: '#A7C080' },
    { name: 'Gruvbox Material', bg: '#1D2021', fg: '#D4BE98', accent: '#E78A4E' },
    { name: 'Monokai', bg: '#272822', fg: '#F8F8F2', accent: '#A6E22E' },
    { name: 'Nord', bg: '#2E3440', fg: '#ECEFF4', accent: '#88C0D0' },
    { name: 'One Dark Pro', bg: '#21252B', fg: '#ABB2BF', accent: '#61AFEF' },
    { name: 'Tokyo Night', bg: '#1A1B26', fg: '#C0CAF5', accent: '#7AA2F7' },
    { name: 'Solarized Dark', bg: '#002B36', fg: '#93A1A1', accent: '#268BD2' },
    { name: 'Vesper', bg: '#101010', fg: '#FFFFFF', accent: '#FFC799' }
  ];

  const FONT_MAP = {
    Inter: "'Inter', -apple-system, BlinkMacSystemFont, 'SF Pro Text', sans-serif",
    'Google Sans': "'Google Sans', 'Product Sans', 'Inter', -apple-system, sans-serif",
    'SF Pro Text': "'SF Pro Text', -apple-system, BlinkMacSystemFont, sans-serif",
    'JetBrains Mono': "'JetBrains Mono', 'SF Mono', 'Fira Code', ui-monospace, monospace",
    'System UI': "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
  };

  const DEFAULTS = {
    timelineMode: 'default',
    themeMode: 'dark',
    contrast: 'default',
    font: 'Inter',
    fontSize: 14,
    preset: 'Default Dark',
    customBg: '#070708',
    customFg: '#FFFFFF',
    customAccent: '#2F71E3'
  };

  function normalizeHex(value, fallback) {
    if (typeof value !== 'string') return fallback;
    const raw = value.trim();
    if (/^#[0-9a-fA-F]{6}$/.test(raw)) return raw.toUpperCase();
    if (/^#[0-9a-fA-F]{3}$/.test(raw)) {
      const r = raw[1];
      const g = raw[2];
      const b = raw[3];
      return `#${r}${r}${g}${g}${b}${b}`.toUpperCase();
    }
    return fallback;
  }

  function hexToRgb(hex) {
    const clean = normalizeHex(hex, '#000000').slice(1);
    return {
      r: parseInt(clean.slice(0, 2), 16),
      g: parseInt(clean.slice(2, 4), 16),
      b: parseInt(clean.slice(4, 6), 16)
    };
  }

  function rgbToHex(r, g, b) {
    const clamp = (n) => Math.max(0, Math.min(255, Math.round(n)));
    return (
      '#' +
      [clamp(r), clamp(g), clamp(b)]
        .map((v) => v.toString(16).padStart(2, '0'))
        .join('')
        .toUpperCase()
    );
  }

  function mixHex(hexA, hexB, weightB) {
    const a = hexToRgb(hexA);
    const b = hexToRgb(hexB);
    const w = Math.max(0, Math.min(1, weightB));
    return rgbToHex(
      a.r * (1 - w) + b.r * w,
      a.g * (1 - w) + b.g * w,
      a.b * (1 - w) + b.b * w
    );
  }

  function resolveEffectiveMode(themeMode) {
    if (themeMode === 'light' || themeMode === 'dark') return themeMode;
    if (global.matchMedia && global.matchMedia('(prefers-color-scheme: light)').matches) {
      return 'light';
    }
    return 'dark';
  }

  function normalizeConfig(input) {
    const src = input && typeof input === 'object' ? input : {};
    const font = Object.prototype.hasOwnProperty.call(FONT_MAP, src.font) ? src.font : DEFAULTS.font;
    const rawSize = Number(src.fontSize);
    const fontSize = Number.isFinite(rawSize) ? Math.max(12, Math.min(16, Math.round(rawSize))) : DEFAULTS.fontSize;
    const themeMode = ['system', 'light', 'dark'].includes(src.themeMode) ? src.themeMode : DEFAULTS.themeMode;
    const contrast = ['default', 'strong'].includes(src.contrast) ? src.contrast : DEFAULTS.contrast;
    const timelineMode = ['default', 'verbose'].includes(src.timelineMode) ? src.timelineMode : DEFAULTS.timelineMode;
    const customBg = normalizeHex(src.customBg, DEFAULTS.customBg);
    const customFg = normalizeHex(src.customFg, DEFAULTS.customFg);
    const customAccent = normalizeHex(src.customAccent, DEFAULTS.customAccent);

    const matchedPreset = DARK_PRESETS.find(
      (p) => p.bg === customBg && p.fg === customFg && p.accent === customAccent
    );
    const preset = matchedPreset ? matchedPreset.name : 'Custom';

    return {
      timelineMode,
      themeMode,
      contrast,
      font,
      fontSize,
      preset,
      customBg,
      customFg,
      customAccent
    };
  }

  function loadAppearance() {
    try {
      const raw = global.localStorage.getItem(STORAGE_KEY);
      if (!raw) return normalizeConfig(DEFAULTS);
      return normalizeConfig(JSON.parse(raw));
    } catch {
      return normalizeConfig(DEFAULTS);
    }
  }

  function saveAppearance(cfg) {
    const normalized = normalizeConfig(cfg);
    try {
      global.localStorage.setItem(STORAGE_KEY, JSON.stringify(normalized));
    } catch {
      // Ignore storage quota/privacy-mode errors
    }
    return normalized;
  }

  function applyAppearance(cfgInput) {
    const cfg = normalizeConfig(cfgInput);
    const root = document.documentElement;
    if (!root) return cfg;

    const effectiveMode = resolveEffectiveMode(cfg.themeMode);
    const isStrong = cfg.contrast === 'strong';
    const fontStack = FONT_MAP[cfg.font] || FONT_MAP.Inter;

    root.style.setProperty('--font-ui', fontStack);
    root.style.setProperty('--font-size-base', `${cfg.fontSize}px`);
    root.style.setProperty('--accent-brand', cfg.customAccent);
    root.style.setProperty('--accent-selection', cfg.customAccent);

    if (effectiveMode === 'light') {
      root.style.colorScheme = 'light';
      root.dataset.theme = 'light';
      root.style.setProperty('--bg-canvas', '#FFFFFF');
      root.style.setProperty('--bg-landing', '#FFFFFF');
      root.style.setProperty('--bg-landing-card', '#FFFFFF');
      root.style.setProperty('--bg-sidebar', '#F5F5F7');
      root.style.setProperty('--bg-surface', '#FFFFFF');
      root.style.setProperty('--bg-surface-hover', '#EAEAEE');
      root.style.setProperty('--bg-settings-content', '#FFFFFF');
      root.style.setProperty('--bg-settings-card', '#F7F7F9');

      root.style.setProperty('--border-hairline', isStrong ? 'rgba(0, 0, 0, 0.18)' : 'rgba(0, 0, 0, 0.08)');
      root.style.setProperty('--border-subtle-focus', isStrong ? 'rgba(0, 0, 0, 0.30)' : 'rgba(0, 0, 0, 0.16)');

      root.style.setProperty('--text-primary', '#18181B');
      root.style.setProperty('--text-secondary', isStrong ? '#3F3F46' : '#52525B');
      root.style.setProperty('--text-muted', isStrong ? '#52525B' : '#71717A');

      root.style.setProperty('--accent-primary-bg', '#18181B');
      root.style.setProperty('--accent-primary-text', '#FFFFFF');

      root.style.setProperty('--status-pass-text', '#15803D');
      root.style.setProperty('--status-pass-bg', 'rgba(21, 128, 61, 0.08)');
      root.style.setProperty('--status-pass-border', 'rgba(21, 128, 61, 0.22)');

      root.style.setProperty('--status-warn-text', '#B45309');
      root.style.setProperty('--status-warn-bg', 'rgba(180, 83, 9, 0.08)');
      root.style.setProperty('--status-warn-border', 'rgba(180, 83, 9, 0.22)');

      root.style.setProperty('--status-fail-text', '#DC2626');
      root.style.setProperty('--status-fail-bg', 'rgba(220, 38, 38, 0.08)');
      root.style.setProperty('--status-fail-border', 'rgba(220, 38, 38, 0.22)');

      root.style.setProperty('--syn-tag', '#7C3AED');
      root.style.setProperty('--syn-attr', '#2563EB');
      root.style.setProperty('--syn-kw', '#2563EB');
      root.style.setProperty('--syn-str', '#15803D');
      root.style.setProperty('--syn-num', '#B45309');
      root.style.setProperty('--syn-comment', '#71717A');
      root.style.setProperty('--syn-punct', '#52525B');
    } else {
      root.style.colorScheme = 'dark';
      root.dataset.theme = 'dark';

      const bgCanvas = cfg.customBg;
      const bgLanding = mixHex(bgCanvas, '#000000', 0.28);
      const bgSidebar = mixHex(bgCanvas, '#FFFFFF', 0.038);
      const bgSurface = mixHex(bgCanvas, '#FFFFFF', 0.068);
      const bgSurfaceHover = mixHex(bgCanvas, '#FFFFFF', 0.11);
      const bgSettingsContent = mixHex(bgCanvas, '#FFFFFF', 0.022);
      const bgSettingsCard = mixHex(bgCanvas, '#FFFFFF', 0.055);

      root.style.setProperty('--bg-canvas', bgCanvas);
      root.style.setProperty('--bg-landing', bgLanding);
      root.style.setProperty('--bg-landing-card', bgLanding);
      root.style.setProperty('--bg-sidebar', bgSidebar);
      root.style.setProperty('--bg-surface', bgSurface);
      root.style.setProperty('--bg-surface-hover', bgSurfaceHover);
      root.style.setProperty('--bg-settings-content', bgSettingsContent);
      root.style.setProperty('--bg-settings-card', bgSettingsCard);

      root.style.setProperty('--border-hairline', isStrong ? 'rgba(255, 255, 255, 0.18)' : 'rgba(255, 255, 255, 0.07)');
      root.style.setProperty('--border-subtle-focus', isStrong ? 'rgba(255, 255, 255, 0.30)' : 'rgba(255, 255, 255, 0.16)');

      root.style.setProperty('--text-primary', cfg.customFg);
      root.style.setProperty('--text-secondary', mixHex(cfg.customFg, bgCanvas, isStrong ? 0.2 : 0.35));
      root.style.setProperty('--text-muted', mixHex(cfg.customFg, bgCanvas, isStrong ? 0.38 : 0.58));

      root.style.setProperty('--accent-primary-bg', '#FFFFFF');
      root.style.setProperty('--accent-primary-text', '#0A0A0B');

      root.style.setProperty('--status-pass-text', '#4ADE80');
      root.style.setProperty('--status-pass-bg', 'rgba(74, 222, 128, 0.08)');
      root.style.setProperty('--status-pass-border', 'rgba(74, 222, 128, 0.18)');

      root.style.setProperty('--status-warn-text', '#FBBF24');
      root.style.setProperty('--status-warn-bg', 'rgba(251, 191, 36, 0.08)');
      root.style.setProperty('--status-warn-border', 'rgba(251, 191, 36, 0.18)');

      root.style.setProperty('--status-fail-text', '#F87171');
      root.style.setProperty('--status-fail-bg', 'rgba(248, 113, 113, 0.08)');
      root.style.setProperty('--status-fail-border', 'rgba(248, 113, 113, 0.18)');

      root.style.setProperty('--syn-tag', '#C4B5FD');
      root.style.setProperty('--syn-attr', '#93C5FD');
      root.style.setProperty('--syn-kw', '#93C5FD');
      root.style.setProperty('--syn-str', '#86EFAC');
      root.style.setProperty('--syn-num', '#FDE68A');
      root.style.setProperty('--syn-comment', mixHex(cfg.customFg, bgCanvas, 0.58));
      root.style.setProperty('--syn-punct', mixHex(cfg.customFg, bgCanvas, 0.35));
    }

    return cfg;
  }

  function resetAppearance() {
    const next = saveAppearance(DEFAULTS);
    return applyAppearance(next);
  }

  // Apply immediately before body paint
  applyAppearance(loadAppearance());

  if (global.matchMedia) {
    const mq = global.matchMedia('(prefers-color-scheme: light)');
    const onSchemeChange = () => {
      const curr = loadAppearance();
      if (curr.themeMode === 'system') applyAppearance(curr);
    };
    if (mq.addEventListener) mq.addEventListener('change', onSchemeChange);
  }

  global.PioneerTheme = {
    STORAGE_KEY,
    DARK_PRESETS,
    FONT_MAP,
    DEFAULTS,
    normalizeHex,
    loadAppearance,
    saveAppearance,
    applyAppearance,
    resetAppearance
  };
})(window);
