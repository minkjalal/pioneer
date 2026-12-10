(function () {
  'use strict';

  const PREFS_STORAGE_KEY = 'pioneer.studio.prefs.v1';
  const REMOVED_PROJECTS_KEY = 'pioneer.removedProjects';

  const LEFT_WIDTH_DEFAULT = 260;
  const LEFT_WIDTH_MIN = 200;
  const LEFT_WIDTH_MAX = 420;
  const RIGHT_WIDTH_DEFAULT = 340;
  const RIGHT_WIDTH_MIN = 260;
  const RIGHT_WIDTH_MAX = 520;

  function clampNum(val, min, max, fallback) {
    const n = Number(val);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, Math.round(n)));
  }

  function getRemovedProjectIds() {
    try {
      const raw = window.localStorage.getItem(REMOVED_PROJECTS_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed.filter((id) => typeof id === 'string') : [];
    } catch {
      return [];
    }
  }

  function saveRemovedProjectIds(ids) {
    try {
      window.localStorage.setItem(REMOVED_PROJECTS_KEY, JSON.stringify([...new Set(ids)]));
    } catch {
      // Ignore storage quota/privacy-mode errors
    }
  }

  function addRemovedProjectId(id) {
    if (!id) return;
    const ids = getRemovedProjectIds();
    if (!ids.includes(id)) {
      ids.push(id);
      saveRemovedProjectIds(ids);
    }
  }

  function unremoveProjectId(id) {
    if (!id) return;
    const ids = getRemovedProjectIds();
    if (ids.includes(id)) {
      saveRemovedProjectIds(ids.filter((item) => item !== id));
    }
  }

  function loadStoredPrefs() {
    try {
      const raw = window.localStorage.getItem(PREFS_STORAGE_KEY);
      if (!raw) return {};
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      return {};
    }
  }

  function saveStoredPrefs(nextPrefs) {
    try {
      window.localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(nextPrefs));
    } catch {
      // Ignore storage quota/privacy-mode errors
    }
  }

  const storedPrefs = loadStoredPrefs();

  const state = {
    activeView: storedPrefs.defaultView === 'workspace' ? 'workspace' : 'landing',
    activeTab: 'ingest',
    projects: [],
    templates: [],
    activeProject: null,
    editorFiles: [],
    activeEditorPath: 'index.html',
    activeDiffPath: null,
    diffMode: 'split',
    capabilities: null,
    activeEventSource: null,
    searchQuery: '',
    leftWidth: clampNum(storedPrefs.leftWidth, LEFT_WIDTH_MIN, LEFT_WIDTH_MAX, LEFT_WIDTH_DEFAULT),
    rightWidth: clampNum(storedPrefs.rightWidth, RIGHT_WIDTH_MIN, RIGHT_WIDTH_MAX, RIGHT_WIDTH_DEFAULT),
    leftCollapsed:
      storedPrefs.sidebarBehavior === 'focus'
        ? true
        : storedPrefs.sidebarBehavior === 'remember'
          ? Boolean(storedPrefs.leftCollapsed)
          : false,
    rightCollapsed:
      storedPrefs.sidebarBehavior === 'focus'
        ? true
        : storedPrefs.sidebarBehavior === 'remember'
          ? Boolean(storedPrefs.rightCollapsed)
          : false,
    prefs: {
      defaultView: storedPrefs.defaultView === 'workspace' ? 'workspace' : 'landing',
      sidebarBehavior: ['remember', 'always-open', 'focus'].includes(storedPrefs.sidebarBehavior)
        ? storedPrefs.sidebarBehavior
        : 'remember'
    },
    history: [],
    historyIndex: -1,
    isTraversingHistory: false,
    pendingRemoveProject: null,
    activeRunEvents: [],
    appearance: window.PioneerTheme ? window.PioneerTheme.loadAppearance() : { timelineMode: 'default' }
  };

  // DOM helpers
  const $ = (id) => document.getElementById(id);

  function clearEl(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  }

  function makeFileIconSvg() {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('width', '12');
    svg.setAttribute('height', '12');
    svg.setAttribute('viewBox', '0 0 16 16');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.3');
    svg.setAttribute('aria-hidden', 'true');
    svg.classList.add('file-icon');
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', 'M4 2.5h5.5L12.5 5.5v8a1 1 0 0 1-1 1h-7.5a1 1 0 0 1-1-1v-10a1 1 0 0 1 1-1z');
    svg.appendChild(path);
    return svg;
  }

  function makeTrashIconSvg() {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('width', '14');
    svg.setAttribute('height', '14');
    svg.setAttribute('viewBox', '0 0 16 16');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.35');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', 'M2.75 4.25h10.5M6 4.25V2.75a.75.75 0 0 1 .75-.75h2.5a.75.75 0 0 1 .75.75v1.5m1.5 0-.55 8.1a1.25 1.25 0 0 1-1.25 1.15H6.3a1.25 1.25 0 0 1-1.25-1.15l-.55-8.1');
    svg.appendChild(path);
    return svg;
  }

  // CSP-safe & XSS-safe syntax highlighter rendering purely via text nodes
  const JS_KW_RE =
    /\b(const|let|var|function|async|await|return|if|else|for|while|import|export|from|new|throw|try|catch|true|false|null|undefined|string|number|boolean)\b/;
  const TOKEN_RE =
    /(\/\/[^\n]*|\/\*[\s\S]*?\*\/|<!--[\s\S]*?-->|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|<\/?[a-zA-Z][a-zA-Z0-9-]*|\b(?:const|let|var|function|async|await|return|if|else|for|while|import|export|from|new|throw|try|catch|true|false|null|undefined|string|number|boolean)\b|\b\d+(?:\.\d+)?\b)/g;

  function tokenizeLineInto(parent, lineText) {
    let cursor = 0;
    TOKEN_RE.lastIndex = 0;
    let match;
    while ((match = TOKEN_RE.exec(lineText)) !== null) {
      if (match.index > cursor) {
        parent.appendChild(document.createTextNode(lineText.slice(cursor, match.index)));
      }
      const tok = match[0];
      let cls = '';
      if (tok.startsWith('//') || tok.startsWith('/*') || tok.startsWith('<!--')) {
        cls = 'tok-comment';
      } else if (tok.startsWith('"') || tok.startsWith("'") || tok.startsWith('`')) {
        cls = 'tok-str';
      } else if (tok.startsWith('<')) {
        cls = 'tok-tag';
      } else if (JS_KW_RE.test(tok)) {
        cls = 'tok-kw';
      } else if (/^\d/.test(tok)) {
        cls = 'tok-num';
      }
      if (cls) {
        parent.appendChild(makeEl('span', cls, tok));
      } else {
        parent.appendChild(document.createTextNode(tok));
      }
      cursor = match.index + tok.length;
    }
    if (cursor < lineText.length) {
      parent.appendChild(document.createTextNode(lineText.slice(cursor)));
    }
  }

  function renderCodeHighlight(source) {
    const layer = $('code-highlight-layer');
    if (!layer) return;
    clearEl(layer);
    const text = String(source || '');
    const flaggedSet = featuresApi ? featuresApi.getFlaggedLineSet(state.activeEditorPath) : new Set();
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const ln = i + 1;
      const lineDiv = makeEl('div', `hl-line${flaggedSet.has(ln) ? ' is-vuln' : ''}`);
      if (lines[i].length > 0) {
        tokenizeLineInto(lineDiv, lines[i]);
      } else {
        lineDiv.appendChild(document.createTextNode(' '));
      }
      layer.appendChild(lineDiv);
    }
    if (featuresApi) {
      featuresApi.onEditorRender(text);
    }
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, {
      credentials: 'same-origin',
      ...options
    });
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text }; }
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  // ============================================================
  // SHELL LAYOUT, VIEW SWITCHING, HISTORY & SIDEBAR STATE
  // ============================================================
  const workspaceGrid = $('workspace-grid');

  function persistPrefs() {
    saveStoredPrefs({
      defaultView: state.prefs.defaultView,
      sidebarBehavior: state.prefs.sidebarBehavior,
      leftCollapsed: state.leftCollapsed,
      rightCollapsed: state.rightCollapsed,
      leftWidth: state.leftWidth,
      rightWidth: state.rightWidth
    });
  }

  function applyPanelWidths() {
    workspaceGrid.style.setProperty('--left-rail-width', `${state.leftWidth}px`);
    workspaceGrid.style.setProperty('--right-panel-width', `${state.rightWidth}px`);
  }

  function applySidebarClasses() {
    applyPanelWidths();
    workspaceGrid.classList.toggle('is-left-collapsed', state.leftCollapsed);
    workspaceGrid.classList.toggle('is-right-collapsed', state.rightCollapsed);
    $('btn-toggle-left-rail').setAttribute('aria-expanded', String(!state.leftCollapsed));
    $('btn-toggle-right-panel').setAttribute('aria-expanded', String(!state.rightCollapsed));
  }

  function attachPanelResizer(handleEl, side) {
    if (!handleEl) return;

    handleEl.addEventListener('dblclick', (ev) => {
      ev.preventDefault();
      if (side === 'left') {
        state.leftWidth = LEFT_WIDTH_DEFAULT;
      } else {
        state.rightWidth = RIGHT_WIDTH_DEFAULT;
      }
      applyPanelWidths();
      persistPrefs();
      window.dispatchEvent(new Event('resize'));
    });

    handleEl.addEventListener('mousedown', (ev) => {
      if (ev.button !== 0) return;
      ev.preventDefault();
      const startX = ev.clientX;
      const startWidth = side === 'left' ? state.leftWidth : state.rightWidth;

      workspaceGrid.classList.add('is-resizing');
      document.body.classList.add('is-col-resizing');
      handleEl.classList.add('is-active');

      const onMouseMove = (moveEv) => {
        const delta = moveEv.clientX - startX;
        if (side === 'left') {
          state.leftWidth = clampNum(startWidth + delta, LEFT_WIDTH_MIN, LEFT_WIDTH_MAX, LEFT_WIDTH_DEFAULT);
        } else {
          state.rightWidth = clampNum(startWidth - delta, RIGHT_WIDTH_MIN, RIGHT_WIDTH_MAX, RIGHT_WIDTH_DEFAULT);
        }
        applyPanelWidths();
      };

      const onMouseUp = () => {
        document.removeEventListener('mousemove', onMouseMove);
        document.removeEventListener('mouseup', onMouseUp);
        workspaceGrid.classList.remove('is-resizing');
        document.body.classList.remove('is-col-resizing');
        handleEl.classList.remove('is-active');
        persistPrefs();
        window.dispatchEvent(new Event('resize'));
      };

      document.addEventListener('mousemove', onMouseMove);
      document.addEventListener('mouseup', onMouseUp);
    });
  }

  attachPanelResizer($('left-resize-handle'), 'left');
  attachPanelResizer($('right-resize-handle'), 'right');

  function setLeftCollapsed(collapsed) {
    state.leftCollapsed = Boolean(collapsed);
    applySidebarClasses();
    persistPrefs();
  }

  function setRightCollapsed(collapsed) {
    state.rightCollapsed = Boolean(collapsed);
    applySidebarClasses();
    persistPrefs();
  }

  function toggleLeftRail() {
    setLeftCollapsed(!state.leftCollapsed);
  }

  function toggleRightPanel() {
    if (state.activeView === 'landing') {
      setActiveView('workspace');
      setRightCollapsed(false);
      return;
    }
    setRightCollapsed(!state.rightCollapsed);
  }

  function updateHistoryButtons() {
    const backBtn = $('btn-history-back');
    const fwdBtn = $('btn-history-forward');
    if (backBtn) backBtn.disabled = state.historyIndex <= 0;
    if (fwdBtn) fwdBtn.disabled = state.historyIndex < 0 || state.historyIndex >= state.history.length - 1;
  }

  function recordHistory() {
    if (state.isTraversingHistory) return;
    const snap = {
      view: state.activeView,
      projectId: state.activeProject ? state.activeProject.id : null,
      tab: state.activeTab
    };
    const curr = state.history[state.historyIndex];
    if (curr && curr.view === snap.view && curr.projectId === snap.projectId && curr.tab === snap.tab) {
      updateHistoryButtons();
      return;
    }
    state.history = state.history.slice(0, state.historyIndex + 1);
    state.history.push(snap);
    state.historyIndex = state.history.length - 1;
    updateHistoryButtons();
  }

  async function navigateHistory(delta) {
    const nextIdx = state.historyIndex + delta;
    if (nextIdx < 0 || nextIdx >= state.history.length) return;
    const snap = state.history[nextIdx];
    state.isTraversingHistory = true;
    try {
      state.historyIndex = nextIdx;
      if (snap.projectId && (!state.activeProject || state.activeProject.id !== snap.projectId)) {
        const exists = state.projects.some((p) => p.id === snap.projectId);
        if (exists) {
          await selectProject(snap.projectId, { openWorkspace: false, pushHistory: false });
        }
      }
      switchTab(snap.tab || 'ingest', { pushHistory: false });
      setActiveView(snap.view || 'landing', { pushHistory: false });
    } finally {
      state.isTraversingHistory = false;
      updateHistoryButtons();
    }
  }

  function setActiveView(view, { pushHistory = true } = {}) {
    const nextView = view === 'workspace' ? 'workspace' : 'landing';
    const prevView = state.activeView;
    state.activeView = nextView;
    workspaceGrid.classList.toggle('is-landing', nextView === 'landing');
    workspaceGrid.classList.toggle('is-workspace', nextView === 'workspace');

    if (nextView === 'workspace' && prevView !== 'workspace') {
      if (state.prefs.sidebarBehavior === 'always-open') {
        state.leftCollapsed = false;
        state.rightCollapsed = false;
      } else if (state.prefs.sidebarBehavior === 'focus') {
        state.leftCollapsed = true;
        state.rightCollapsed = true;
      }
    }
    applySidebarClasses();
    if (pushHistory) recordHistory();
  }

  $('btn-toggle-left-rail').addEventListener('click', toggleLeftRail);
  $('btn-topbar-open-left').addEventListener('click', () => setLeftCollapsed(false));
  $('btn-reopen-left-rail').addEventListener('click', () => setLeftCollapsed(false));
  $('btn-toggle-right-panel').addEventListener('click', toggleRightPanel);

  $('btn-home-emblem').addEventListener('click', () => setActiveView('landing'));
  $('btn-topbar-home').addEventListener('click', () => setActiveView('landing'));

  $('btn-history-back').addEventListener('click', () => navigateHistory(-1));
  $('btn-history-forward').addEventListener('click', () => navigateHistory(1));

  $('btn-toggle-fixtures').addEventListener('click', () => {
    const body = $('fixtures-accordion-body');
    const collapsed = body.classList.toggle('is-collapsed');
    $('btn-toggle-fixtures').setAttribute('aria-expanded', String(!collapsed));
  });

  // Quick Search
  function toggleQuickSearch(forceState) {
    const wrap = $('rail-search-wrap');
    const btn = $('btn-quick-search');
    const input = $('rail-search-input');
    const shouldOpen = forceState !== undefined ? forceState : wrap.classList.contains('is-hidden');
    wrap.classList.toggle('is-hidden', !shouldOpen);
    btn.setAttribute('aria-expanded', String(shouldOpen));
    if (shouldOpen) {
      input.focus();
      input.select();
    } else if (state.searchQuery) {
      input.value = '';
      state.searchQuery = '';
      renderProjectList(state.activeProject ? state.activeProject.id : null);
      renderTemplateList();
    }
  }

  $('btn-quick-search').addEventListener('click', () => toggleQuickSearch());
  $('rail-search-input').addEventListener('input', (ev) => {
    state.searchQuery = ev.target.value.trim().toLowerCase();
    if (state.searchQuery) {
      const body = $('fixtures-accordion-body');
      body.classList.remove('is-collapsed');
      $('btn-toggle-fixtures').setAttribute('aria-expanded', 'true');
    }
    renderProjectList(state.activeProject ? state.activeProject.id : null);
    renderTemplateList();
  });
  $('rail-search-input').addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      toggleQuickSearch(false);
    }
  });

  // ============================================================
  // TOP MENU BAR DROPDOWNS & ACTIONS
  // ============================================================
  const menuGroups = Array.from(document.querySelectorAll('.menu-group'));

  function closeAllMenus() {
    for (const grp of menuGroups) {
      grp.classList.remove('is-open');
      const trig = grp.querySelector('.menu-trigger');
      if (trig) trig.setAttribute('aria-expanded', 'false');
    }
  }

  function openMenuGroup(group) {
    closeAllMenus();
    group.classList.add('is-open');
    const trig = group.querySelector('.menu-trigger');
    if (trig) trig.setAttribute('aria-expanded', 'true');
  }

  for (const grp of menuGroups) {
    const trigger = grp.querySelector('.menu-trigger');
    trigger.addEventListener('click', (ev) => {
      ev.stopPropagation();
      const wasOpen = grp.classList.contains('is-open');
      if (wasOpen) closeAllMenus();
      else openMenuGroup(grp);
    });
    trigger.addEventListener('mouseenter', () => {
      if (menuGroups.some((g) => g.classList.contains('is-open')) && !grp.classList.contains('is-open')) {
        openMenuGroup(grp);
      }
    });
  }

  document.addEventListener('click', (ev) => {
    if (!ev.target.closest('.app-menubar')) {
      closeAllMenus();
    }
    if (!ev.target.closest('#preset-dropdown')) {
      closePresetDropdown();
    }
  });

  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      closeAllMenus();
      closePresetDropdown();
      closeSettingsModal();
      closeAboutModal();
      closeRemoveProjectModal();
      if (featuresApi) featuresApi.closeOverlays();
    }
  });

  async function handleMenuAction(action, btn) {
    if (featuresApi && featuresApi.handleMenuAction(action)) {
      return;
    }
    closeAllMenus();
    if (action === 'home') {
      setActiveView('landing');
    } else if (action === 'about') {
      openAboutModal();
    } else if (action === 'settings') {
      openSettingsModal('specs');
    } else if (action === 'new-project') {
      startNewWorkspace();
    } else if (action === 'browse-files') {
      $('file-input').click();
    } else if (action === 'load-template') {
      const key = btn.getAttribute('data-template-key') || '';
      if (state.templates.length === 0) {
        await loadTemplates();
      }
      const match = state.templates.find(
        (t) => t.id.toLowerCase().includes(key) || t.name.toLowerCase().includes(key)
      );
      if (match) {
        loadTemplateIntoEditor(match);
      }
    } else if (action === 'export-zip') {
      if (state.activeProject) {
        $('btn-export-zip').click();
      }
    } else if (action === 'toggle-left-rail') {
      toggleLeftRail();
    } else if (action === 'toggle-right-panel') {
      toggleRightPanel();
    } else if (action === 'switch-tab') {
      const tab = btn.getAttribute('data-tab') || 'ingest';
      setActiveView('workspace', { pushHistory: false });
      switchTab(tab);
    } else if (action === 'focus-mode') {
      if (state.activeView !== 'workspace') {
        setActiveView('workspace', { pushHistory: false });
      }
      setLeftCollapsed(true);
      setRightCollapsed(true);
      recordHistory();
    } else if (action === 'reset-layout') {
      state.leftWidth = LEFT_WIDTH_DEFAULT;
      state.rightWidth = RIGHT_WIDTH_DEFAULT;
      state.leftCollapsed = false;
      state.rightCollapsed = false;
      applySidebarClasses();
      persistPrefs();
      window.dispatchEvent(new Event('resize'));
    } else if (action === 'toggle-fullscreen') {
      try {
        if (!document.fullscreenElement) {
          await document.documentElement.requestFullscreen();
        } else {
          await document.exitFullscreen();
        }
      } catch {
        // Fullscreen may be blocked by browser permissions
      }
    }
  }

  document.querySelectorAll('.menu-item[data-action]').forEach((item) => {
    item.addEventListener('click', () => {
      handleMenuAction(item.getAttribute('data-action'), item);
    });
  });

  // ============================================================
  // SETTINGS, APPEARANCE & ABOUT MODALS
  // ============================================================
  function switchSettingsTab(tabName) {
    document.querySelectorAll('.settings-nav-btn[data-settings-tab]').forEach((btn) => {
      const active = btn.getAttribute('data-settings-tab') === tabName;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', String(active));
    });
    $('settings-panel-specs').classList.toggle('is-active', tabName === 'specs');
    $('settings-panel-appearance').classList.toggle('is-active', tabName === 'appearance');
    $('settings-panel-prefs').classList.toggle('is-active', tabName === 'prefs');
  }

  function closePresetDropdown() {
    const menu = $('preset-dropdown-menu');
    const btn = $('btn-preset-dropdown');
    if (menu) menu.classList.add('is-hidden');
    if (btn) btn.setAttribute('aria-expanded', 'false');
  }

  function renderPresetDropdownMenu() {
    const menu = $('preset-dropdown-menu');
    if (!menu || !window.PioneerTheme) return;
    clearEl(menu);
    const activePreset = state.appearance.preset;

    for (const p of window.PioneerTheme.DARK_PRESETS) {
      const opt = makeEl('button', `preset-option${p.name === activePreset ? ' is-active' : ''}`);
      opt.type = 'button';
      opt.setAttribute('role', 'option');
      opt.setAttribute('aria-selected', String(p.name === activePreset));

      const left = makeEl('span', 'preset-option-left');
      left.appendChild(makeEl('span', '', p.name));
      const check = makeEl('span', 'preset-check', p.name === activePreset ? '✓' : '');
      opt.appendChild(left);
      opt.appendChild(check);

      opt.addEventListener('click', () => {
        updateAppearance({
          preset: p.name,
          customBg: p.bg,
          customFg: p.fg,
          customAccent: p.accent
        });
        closePresetDropdown();
      });
      menu.appendChild(opt);
    }
  }

  function syncAppearanceControls() {
    const cfg = state.appearance;
    if (!cfg) return;

    document.querySelectorAll('#seg-timeline-mode .seg-btn').forEach((btn) => {
      btn.classList.toggle('is-active', btn.getAttribute('data-timeline-mode') === cfg.timelineMode);
    });
    document.querySelectorAll('#seg-theme-mode .seg-btn').forEach((btn) => {
      btn.classList.toggle('is-active', btn.getAttribute('data-theme-mode') === cfg.themeMode);
    });
    document.querySelectorAll('#seg-contrast .seg-btn').forEach((btn) => {
      btn.classList.toggle('is-active', btn.getAttribute('data-contrast') === cfg.contrast);
    });

    $('select-appearance-font').value = cfg.font || 'Inter';
    $('select-appearance-font-size').value = String(cfg.fontSize || 14);
    $('preset-dropdown-label').textContent = cfg.preset || 'Default Dark';

    $('color-bg-picker').value = cfg.customBg;
    $('color-bg-hex').value = cfg.customBg;
    $('color-fg-picker').value = cfg.customFg;
    $('color-fg-hex').value = cfg.customFg;
    $('color-accent-picker').value = cfg.customAccent;
    $('color-accent-hex').value = cfg.customAccent;

    renderPresetDropdownMenu();
  }

  function updateAppearance(patch, { rerender = false } = {}) {
    if (!window.PioneerTheme) return;
    const merged = { ...state.appearance, ...patch };
    const saved = window.PioneerTheme.saveAppearance(merged);
    state.appearance = window.PioneerTheme.applyAppearance(saved);
    syncAppearanceControls();
    if (rerender) {
      rerenderTimeline();
    }
  }

  function wireColorPair(pickerId, hexId, fieldKey) {
    const picker = $(pickerId);
    const hexInput = $(hexId);

    picker.addEventListener('input', () => {
      const val = picker.value.toUpperCase();
      hexInput.value = val;
      updateAppearance({ [fieldKey]: val });
    });

    hexInput.addEventListener('input', () => {
      const raw = hexInput.value.trim();
      if (/^#[0-9a-fA-F]{6}$/.test(raw)) {
        const upper = raw.toUpperCase();
        picker.value = upper;
        updateAppearance({ [fieldKey]: upper });
      }
    });

    hexInput.addEventListener('change', () => {
      const fallback = state.appearance[fieldKey];
      const normalized = window.PioneerTheme ? window.PioneerTheme.normalizeHex(hexInput.value, fallback) : fallback;
      hexInput.value = normalized;
      picker.value = normalized;
      updateAppearance({ [fieldKey]: normalized });
    });
  }

  function openSettingsModal(tabName = 'specs') {
    switchSettingsTab(tabName);
    syncAppearanceControls();
    $('pref-default-view').value = state.prefs.defaultView;
    $('pref-sidebar-behavior').value = state.prefs.sidebarBehavior;
    $('settings-modal').classList.remove('is-hidden');
  }

  function closeSettingsModal() {
    closePresetDropdown();
    $('settings-modal').classList.add('is-hidden');
  }

  function openAboutModal() {
    $('about-modal').classList.remove('is-hidden');
  }

  function closeAboutModal() {
    $('about-modal').classList.add('is-hidden');
  }

  function openRemoveProjectModal(proj) {
    state.pendingRemoveProject = proj;
    $('remove-project-title').textContent = `Remove "${proj.name}"?`;
    $('remove-project-modal').classList.remove('is-hidden');
  }

  function closeRemoveProjectModal() {
    state.pendingRemoveProject = null;
    $('remove-project-modal').classList.add('is-hidden');
  }

  function confirmRemoveProject() {
    const target = state.pendingRemoveProject;
    if (!target) {
      closeRemoveProjectModal();
      return;
    }
    addRemovedProjectId(target.id);
    state.projects = state.projects.filter((p) => p.id !== target.id);

    if (state.activeProject && state.activeProject.id === target.id) {
      state.activeProject = null;
      state.editorFiles = [];
      state.activeEditorPath = 'index.html';
      renderEditorTree();
      setActiveView('landing');
      if (featuresApi) featuresApi.onProjectOrFilesChanged();
    }

    renderProjectList(state.activeProject ? state.activeProject.id : null);
    closeRemoveProjectModal();
  }

  $('btn-open-settings').addEventListener('click', () => openSettingsModal('specs'));
  $('btn-close-settings').addEventListener('click', closeSettingsModal);
  $('settings-modal').addEventListener('click', (ev) => {
    if (ev.target === $('settings-modal')) closeSettingsModal();
  });

  $('btn-close-about').addEventListener('click', closeAboutModal);
  $('about-modal').addEventListener('click', (ev) => {
    if (ev.target === $('about-modal')) closeAboutModal();
  });

  $('btn-cancel-remove-project').addEventListener('click', closeRemoveProjectModal);
  $('btn-confirm-remove-project').addEventListener('click', confirmRemoveProject);
  $('remove-project-modal').addEventListener('click', (ev) => {
    if (ev.target === $('remove-project-modal')) closeRemoveProjectModal();
  });

  document.querySelectorAll('.settings-nav-btn[data-settings-tab]').forEach((btn) => {
    btn.addEventListener('click', () => switchSettingsTab(btn.getAttribute('data-settings-tab')));
  });

  document.querySelectorAll('#seg-timeline-mode .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      updateAppearance({ timelineMode: btn.getAttribute('data-timeline-mode') }, { rerender: true });
    });
  });

  document.querySelectorAll('#seg-theme-mode .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      updateAppearance({ themeMode: btn.getAttribute('data-theme-mode') });
    });
  });

  document.querySelectorAll('#seg-contrast .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      updateAppearance({ contrast: btn.getAttribute('data-contrast') });
    });
  });

  $('select-appearance-font').addEventListener('change', (ev) => {
    updateAppearance({ font: ev.target.value });
  });

  $('select-appearance-font-size').addEventListener('change', (ev) => {
    updateAppearance({ fontSize: Number(ev.target.value) });
  });

  $('btn-preset-dropdown').addEventListener('click', (ev) => {
    ev.stopPropagation();
    const menu = $('preset-dropdown-menu');
    const willOpen = menu.classList.contains('is-hidden');
    menu.classList.toggle('is-hidden', !willOpen);
    $('btn-preset-dropdown').setAttribute('aria-expanded', String(willOpen));
  });

  wireColorPair('color-bg-picker', 'color-bg-hex', 'customBg');
  wireColorPair('color-fg-picker', 'color-fg-hex', 'customFg');
  wireColorPair('color-accent-picker', 'color-accent-hex', 'customAccent');

  $('btn-reset-appearance').addEventListener('click', () => {
    if (!window.PioneerTheme) return;
    state.appearance = window.PioneerTheme.resetAppearance();
    syncAppearanceControls();
    rerenderTimeline();
  });

  $('pref-default-view').addEventListener('change', (ev) => {
    state.prefs.defaultView = ev.target.value === 'workspace' ? 'workspace' : 'landing';
    persistPrefs();
  });

  $('pref-sidebar-behavior').addEventListener('change', (ev) => {
    const val = ev.target.value;
    state.prefs.sidebarBehavior = ['remember', 'always-open', 'focus'].includes(val) ? val : 'remember';
    if (state.prefs.sidebarBehavior === 'always-open') {
      setLeftCollapsed(false);
      setRightCollapsed(false);
    } else if (state.prefs.sidebarBehavior === 'focus') {
      setLeftCollapsed(true);
      setRightCollapsed(true);
    }
    persistPrefs();
  });

  // ============================================================
  // TABS
  // ============================================================
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab')));
  });

  function switchTab(tabName, { pushHistory = true } = {}) {
    if (featuresApi) featuresApi.closeAttackMap();
    state.activeTab = tabName;
    document.querySelectorAll('.tab-btn').forEach((b) => {
      b.classList.toggle('is-active', b.getAttribute('data-tab') === tabName);
    });
    document.querySelectorAll('.tab-panel').forEach((p) => {
      p.classList.toggle('is-active', p.id === `panel-${tabName}`);
    });
    if (pushHistory && state.activeView === 'workspace') {
      recordHistory();
    }
  }

  // ============================================================
  // CAPABILITIES & PLAYGROUND RAM/CPU OPTIONS
  // ============================================================
  async function loadCapabilities() {
    const caps = await apiJson('/api/sandbox/capabilities');
    state.capabilities = caps;
    const policy = caps.policy;

    const driverChip = $('topbar-driver-chip');
    const landingDriverChip = $('landing-driver-chip');
    const aboutDriverInfo = $('about-driver-info');
    const driverBadge = $('sandbox-driver-badge');
    const fallbackBanner = $('sandbox-fallback-banner');

    if (caps.dockerAvailable) {
      const label = `Docker v${caps.dockerVersion}`;
      driverChip.textContent = `Sandbox: ${label}`;
      if (landingDriverChip) landingDriverChip.textContent = label;
      if (aboutDriverInfo) aboutDriverInfo.textContent = label;
      driverBadge.textContent = 'DOCKER';
      driverBadge.className = 'mini-badge badge-pass';
      fallbackBanner.classList.add('is-hidden');
    } else {
      driverChip.textContent = 'Sandbox: Local Isolated Worker';
      if (landingDriverChip) landingDriverChip.textContent = 'Local Isolated Worker';
      if (aboutDriverInfo) aboutDriverInfo.textContent = 'Local Isolated Worker';
      driverBadge.textContent = 'FALLBACK';
      driverBadge.className = 'mini-badge badge-warn';
      fallbackBanner.textContent = caps.fallbackReason;
      fallbackBanner.classList.remove('is-hidden');
    }

    const ramSelect = $('select-ram-gb');
    const cpuSelect = $('select-cpus');
    const prevRam = ramSelect.value || String(policy.defaultRamGb);
    const prevCpu = cpuSelect.value || String(policy.defaultCpus);

    clearEl(ramSelect);
    for (const r of policy.ramOptionsGb) {
      const opt = makeEl('option', '', `${r} GB RAM`);
      opt.value = String(r);
      ramSelect.appendChild(opt);
    }
    ramSelect.value = policy.ramOptionsGb.includes(Number(prevRam)) ? prevRam : String(policy.defaultRamGb);

    clearEl(cpuSelect);
    for (const c of policy.cpuOptions) {
      const opt = makeEl('option', '', `${c} vCPU`);
      opt.value = String(c);
      cpuSelect.appendChild(opt);
    }
    cpuSelect.value = policy.cpuOptions.includes(Number(prevCpu)) ? prevCpu : String(policy.defaultCpus);

    $('playground-mode-badge').textContent = policy.vpsConnected
      ? `VPS ${policy.minRamGb}–${policy.maxRamGb} GB`
      : `${policy.minRamGb}–${policy.maxRamGb} GB`;

    $('vps-scale-summary').textContent = policy.vpsConnected
      ? `VPS connected (${policy.vpsDomain || 'remote node'}): unlocked up to ${policy.maxRamGb} GB RAM & ${policy.maxCpus} vCPU.`
      : `Local cap active (${policy.minRamGb}–${policy.maxRamGb} GB / ${policy.minCpus}–${policy.maxCpus} cores). Connect a VPS to unlock higher RAM & CPU tiers.`;

    updateCapLabel();
  }

  function updateCapLabel() {
    $('tel-assigned-cap').textContent = `${$('select-ram-gb').value} GB / ${$('select-cpus').value} vCPU`;
  }
  $('select-ram-gb').addEventListener('change', updateCapLabel);
  $('select-cpus').addEventListener('change', updateCapLabel);

  // VPS Config Form
  async function loadVpsConfig() {
    const data = await apiJson('/api/vps');
    $('vps-connected-chk').checked = Boolean(data.vps.connected);
    $('vps-domain-input').value = data.vps.domain || '';
    $('vps-endpoint-input').value = data.vps.endpointUrl || '';
    $('vps-max-ram').value = data.vps.maxRamGb || 32;
    $('vps-max-cpus').value = data.vps.maxCpus || 16;
  }

  $('btn-toggle-vps').addEventListener('click', () => {
    $('vps-config-form').classList.toggle('is-hidden');
  });

  $('vps-config-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    await apiJson('/api/vps', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        connected: $('vps-connected-chk').checked,
        domain: $('vps-domain-input').value.trim(),
        endpointUrl: $('vps-endpoint-input').value.trim(),
        maxRamGb: Number($('vps-max-ram').value),
        maxCpus: Number($('vps-max-cpus').value)
      })
    });
    await loadCapabilities();
    $('vps-config-form').classList.add('is-hidden');
  });

  // ============================================================
  // TEMPLATES & PROJECTS LIST
  // ============================================================
  async function loadTemplates() {
    const data = await apiJson('/api/templates');
    state.templates = data.templates || [];
    renderTemplateList();
  }

  function renderTemplateList() {
    const list = $('template-list');
    clearEl(list);
    const query = state.searchQuery;
    const filtered = query
      ? state.templates.filter((tpl) => tpl.name.toLowerCase().includes(query) || tpl.id.toLowerCase().includes(query))
      : state.templates;

    if (filtered.length === 0) {
      list.appendChild(makeEl('div', 'rail-empty-search', 'No matching fixtures'));
      return;
    }

    for (const tpl of filtered) {
      const btn = makeEl('button', 'template-item');
      btn.type = 'button';
      const title = makeEl('span', 'project-item-title', tpl.name.split(' (')[0]);
      const badge = makeEl('span', 'template-load-pill', 'Load');
      btn.appendChild(title);
      btn.appendChild(badge);
      btn.addEventListener('click', () => loadTemplateIntoEditor(tpl));
      list.appendChild(btn);
    }
  }

  function loadTemplateIntoEditor(tpl) {
    state.editorFiles = (tpl.files || []).map((f) => ({ ...f }));
    state.activeEditorPath = state.editorFiles[0] ? state.editorFiles[0].path : 'index.html';
    $('policy-age-gate').checked = Boolean(tpl.edgeConfig && tpl.edgeConfig.ageGateEnabled);
    $('policy-waf').checked = Boolean(tpl.fortifyConfig && tpl.fortifyConfig.wafEnabled);
    $('policy-csp').checked = Boolean(tpl.fortifyConfig && tpl.fortifyConfig.strictCsp);
    renderEditorTree();
    setActiveView('workspace', { pushHistory: false });
    switchTab('ingest');
    if (featuresApi) featuresApi.onProjectOrFilesChanged();
    $('dropzone-status').textContent = `Loaded "${tpl.name}" — click Scan & Deploy Code to run AST & Sandbox checks.`;
  }

  async function loadProjects(selectId = null, { openWorkspace = false } = {}) {
    if (selectId) {
      unremoveProjectId(selectId);
    }
    const data = await apiJson('/api/projects');
    const removedSet = new Set(getRemovedProjectIds());
    state.projects = (data.projects || []).filter((p) => !removedSet.has(p.id));
    const candidateId = selectId || (state.activeProject && state.activeProject.id) || (state.projects[0] && state.projects[0].id);
    const targetId = state.projects.some((p) => p.id === candidateId)
      ? candidateId
      : state.projects[0] && state.projects[0].id;
    renderProjectList(targetId);
    if (targetId) {
      await selectProject(targetId, { openWorkspace, pushHistory: openWorkspace });
    } else {
      state.activeProject = null;
      state.editorFiles = [];
      state.activeEditorPath = 'index.html';
      renderEditorTree();
    }
  }

  function renderProjectList(activeId) {
    const list = $('project-list');
    clearEl(list);

    if (state.projects.length === 0) {
      list.appendChild(makeEl('div', 'projects-empty', 'No projects yet'));
      return;
    }

    const query = state.searchQuery;
    const filtered = query
      ? state.projects.filter((p) => p.name.toLowerCase().includes(query) || p.id.toLowerCase().includes(query))
      : state.projects;

    if (filtered.length === 0) {
      list.appendChild(makeEl('div', 'rail-empty-search', 'No matching projects'));
      return;
    }

    for (const p of filtered) {
      const row = makeEl('div', `project-item${p.id === activeId ? ' is-active' : ''}`);
      row.setAttribute('role', 'button');
      row.setAttribute('tabindex', '0');

      const title = makeEl('span', 'project-item-title', p.name);
      const rightSlot = makeEl('span', 'project-right-slot');
      const pill = makeEl(
        'span',
        `project-dot-pill${p.status === 'LIVE' ? ' is-live' : ''}`,
        p.status || 'READY'
      );
      const removeBtn = makeEl('button', 'project-remove-btn');
      removeBtn.type = 'button';
      removeBtn.setAttribute('title', 'Remove project');
      removeBtn.setAttribute('aria-label', 'Remove project');
      removeBtn.appendChild(makeTrashIconSvg());
      removeBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        openRemoveProjectModal(p);
      });

      rightSlot.appendChild(pill);
      rightSlot.appendChild(removeBtn);
      row.appendChild(title);
      row.appendChild(rightSlot);

      row.addEventListener('click', () => selectProject(p.id, { openWorkspace: true, pushHistory: true }));
      row.addEventListener('keydown', (ev) => {
        if (ev.target !== row) return;
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          selectProject(p.id, { openWorkspace: true, pushHistory: true });
        }
      });
      list.appendChild(row);
    }
  }

  async function selectProject(projectId, { openWorkspace = false, pushHistory = false } = {}) {
    const data = await apiJson(`/api/projects/${encodeURIComponent(projectId)}`);
    const proj = data.project;
    state.activeProject = proj;
    state.editorFiles = (proj.files || []).map((f) => ({ ...f }));
    state.activeEditorPath = state.editorFiles[0] ? state.editorFiles[0].path : 'index.html';

    renderProjectList(proj.id);
    renderProjectHeader(proj);
    renderEditorTree();
    renderDiffAndVault(proj);
    renderPreviewAndWaf(proj);

    if (proj.latestRun) {
      renderRunSnapshot(proj.latestRun);
    } else {
      resetStageBadges();
    }

    if (openWorkspace) {
      setActiveView('workspace', { pushHistory });
    }
    if (featuresApi) {
      featuresApi.onProjectOrFilesChanged();
    }
  }

  function renderProjectHeader(proj) {
    $('topbar-project-name').textContent = proj.name;
    const statusEl = $('topbar-project-status');
    statusEl.textContent = proj.status;
    statusEl.className = 'status-badge';
    if (proj.status === 'LIVE') statusEl.classList.add('is-live');
    else if (proj.status === 'FAILED') statusEl.classList.add('is-failed');
    else if (proj.status === 'RUNNING' || proj.status === 'VERIFYING') statusEl.classList.add('is-running');

    const score = (proj.sanitized && proj.sanitized.score) || { gradeBefore: 'A+', gradeAfter: 'A+', before: 100, after: 100 };
    $('topbar-grade-pill').textContent = `${score.gradeBefore} → ${score.gradeAfter}`;

    const scoreReadout = $('canvas-score-summary');
    clearEl(scoreReadout);
    scoreReadout.appendChild(document.createTextNode(`Score ${score.before}/100 → `));
    scoreReadout.appendChild(makeEl('span', 'score-after', `${score.after}/100`));

    $('policy-age-gate').checked = Boolean(proj.edgeConfig && proj.edgeConfig.ageGateEnabled);
    $('policy-waf').checked = Boolean(proj.fortifyConfig && proj.fortifyConfig.wafEnabled);
    $('policy-csp').checked = Boolean(proj.fortifyConfig && proj.fortifyConfig.strictCsp);

    $('btn-export-zip').href = `/api/projects/${encodeURIComponent(proj.id)}/export?format=zip`;
    $('link-open-deployed').href = proj.deployedUrl;
    $('deployed-preview-frame').src = `${proj.deployedUrl}?t=${Date.now()}`;
    if (featuresApi) featuresApi.onProjectOrFilesChanged();
  }

  // ============================================================
  // EDITOR FILE TREE & SOURCE EDITOR
  // ============================================================
  function renderEditorTree() {
    const tree = $('editor-file-tree');
    clearEl(tree);
    for (const file of state.editorFiles) {
      const btn = makeEl('button', `file-node${file.path === state.activeEditorPath ? ' is-active' : ''}`);
      btn.type = 'button';
      const labelWrap = makeEl('span', 'file-node-label');
      labelWrap.appendChild(makeFileIconSvg());
      labelWrap.appendChild(makeEl('span', '', file.path));
      btn.appendChild(labelWrap);
      btn.addEventListener('click', () => {
        saveActiveEditorBuffer();
        state.activeEditorPath = file.path;
        renderEditorTree();
      });
      tree.appendChild(btn);
    }

    const active = state.editorFiles.find((f) => f.path === state.activeEditorPath) || state.editorFiles[0];
    if (active) {
      state.activeEditorPath = active.path;
      $('active-editor-filename').textContent = active.path;
      $('code-editor').value = active.content || '';
      renderCodeHighlight(active.content || '');
      updateEditorStats();
    } else {
      $('active-editor-filename').textContent = 'empty';
      $('code-editor').value = '';
      renderCodeHighlight('');
      $('active-editor-stats').textContent = '0 LINES · 0 B';
    }
  }

  function saveActiveEditorBuffer() {
    const active = state.editorFiles.find((f) => f.path === state.activeEditorPath);
    if (active) {
      active.content = $('code-editor').value;
    }
  }

  function updateEditorStats() {
    const val = $('code-editor').value;
    const lines = val ? val.split('\n').length : 0;
    const bytes = new Blob([val]).size;
    $('active-editor-stats').textContent = `${lines} LINES · ${bytes} B`;
  }

  $('code-editor').addEventListener('input', () => {
    saveActiveEditorBuffer();
    renderCodeHighlight($('code-editor').value);
    updateEditorStats();
  });

  $('code-editor').addEventListener('scroll', () => {
    const layer = $('code-highlight-layer');
    if (layer) {
      layer.scrollTop = $('code-editor').scrollTop;
      layer.scrollLeft = $('code-editor').scrollLeft;
    }
    if (featuresApi) {
      featuresApi.syncGutterScroll();
    }
  });

  $('btn-add-file').addEventListener('click', () => {
    saveActiveEditorBuffer();
    const nextIdx = state.editorFiles.length + 1;
    const newPath = `module-${nextIdx}.js`;
    state.editorFiles.push({ path: newPath, kind: 'js', content: '// New module\n' });
    state.activeEditorPath = newPath;
    renderEditorTree();
  });

  function startNewWorkspace() {
    state.activeProject = null;
    state.editorFiles = [];
    state.activeEditorPath = 'index.html';
    if (featuresApi) featuresApi.closeAttackMap();
    renderEditorTree();
    renderProjectList(null);
    if (featuresApi) featuresApi.onProjectOrFilesChanged();

    $('landing-code-input').value = '';
    $('file-input').value = '';
    $('dropzone-status').textContent = 'Babel · parse5 · PostCSS AST · AES-256-GCM · Isolated Sandbox';
    setActiveView('landing');
    $('landing-code-input').focus();
  }

  function openStarterWorkspace() {
    state.editorFiles = [
      { path: 'index.html', kind: 'html', content: '<div class="age-gate"><h1>18+</h1></div>\n<main><h1>New AI App</h1></main>' },
      { path: 'app.js', kind: 'js', content: 'const apiKey = "sk_live_demo_secret_1234";\n' }
    ];
    state.activeEditorPath = 'index.html';
    renderEditorTree();
    setActiveView('workspace', { pushHistory: false });
    switchTab('ingest');
  }

  $('btn-new-upload').addEventListener('click', startNewWorkspace);

  // ============================================================
  // DIFF & VAULT RENDERING
  // ============================================================
  function renderDiffAndVault(proj) {
    const perFile = (proj.sanitized && proj.sanitized.perFile) || [];
    const diffTree = $('diff-file-tree');
    clearEl(diffTree);

    if (!state.activeDiffPath || !perFile.some((f) => f.path === state.activeDiffPath)) {
      const preferred = perFile.find((f) => f.findings && f.findings.length > 0) || perFile[0];
      state.activeDiffPath = preferred ? preferred.path : null;
    }

    for (const f of perFile) {
      const btn = makeEl('button', `file-node${f.path === state.activeDiffPath ? ' is-active' : ''}`);
      btn.type = 'button';
      const labelWrap = makeEl('span', 'file-node-label');
      labelWrap.appendChild(makeFileIconSvg());
      labelWrap.appendChild(makeEl('span', '', f.path));
      const countSpan = makeEl('span', 'mini-badge', String((f.findings && f.findings.length) || 0));
      btn.appendChild(labelWrap);
      btn.appendChild(countSpan);
      btn.addEventListener('click', () => {
        state.activeDiffPath = f.path;
        renderDiffAndVault(proj);
      });
      diffTree.appendChild(btn);
    }

    const activeFile = perFile.find((f) => f.path === state.activeDiffPath);
    const leftEl = $('diff-left-lines');
    const rightEl = $('diff-right-lines');
    clearEl(leftEl);
    clearEl(rightEl);

    if (activeFile) {
      $('diff-active-path').textContent = activeFile.path;
      $('diff-unified-view').textContent = activeFile.unifiedPatch || '';

      for (const row of activeFile.diff || []) {
        if (row.type !== 'add') {
          const line = makeEl('div', `diff-line${row.type === 'remove' ? ' is-remove' : ''}`);
          line.appendChild(makeEl('span', 'diff-ln', String(row.oldLine || '')));
          line.appendChild(makeEl('span', '', row.text));
          leftEl.appendChild(line);
        }
        if (row.type !== 'remove') {
          const line = makeEl('div', `diff-line${row.type === 'add' ? ' is-add' : ''}`);
          line.appendChild(makeEl('span', 'diff-ln', String(row.newLine || '')));
          line.appendChild(makeEl('span', '', row.text));
          rightEl.appendChild(line);
        }
      }
    }

    const findings = (proj.sanitized && proj.sanitized.findings) || [];
    $('findings-summary-meta').textContent = `${findings.length} finding(s) remediated`;
    const findingsList = $('findings-list');
    clearEl(findingsList);
    if (findings.length === 0) {
      findingsList.appendChild(makeEl('div', 'timeline-empty', 'Zero security exposures detected in AST analysis.'));
    } else {
      for (const f of findings) {
        const row = makeEl('div', 'finding-row');
        const left = makeEl('div', '', `${f.file}:${f.line} — ${f.detail}`);
        const sev = makeEl('span', `sev-pill sev-${f.severity}`, `${f.severity} · ${f.rule}`);
        row.appendChild(left);
        row.appendChild(sev);
        findingsList.appendChild(row);
      }
    }

    const secrets = proj.vaultSecrets || [];
    $('vault-count-badge').textContent = String(secrets.length);
    const vaultList = $('vault-list');
    clearEl(vaultList);
    if (secrets.length === 0) {
      vaultList.appendChild(makeEl('div', 'timeline-empty', 'No hardcoded secrets extracted.'));
    } else {
      for (const s of secrets) {
        const item = makeEl('div', 'vault-item');
        item.appendChild(makeEl('strong', '', s.keyName));
        item.appendChild(makeEl('div', '', `${s.maskedPreview} (${s.algorithm})`));
        vaultList.appendChild(item);
      }
    }
  }

  $('btn-diff-split').addEventListener('click', () => {
    $('btn-diff-split').classList.add('is-active');
    $('btn-diff-unified').classList.remove('is-active');
    $('diff-split-view').classList.remove('is-hidden');
    $('diff-unified-view').classList.add('is-hidden');
  });

  $('btn-diff-unified').addEventListener('click', () => {
    $('btn-diff-unified').classList.add('is-active');
    $('btn-diff-split').classList.remove('is-active');
    $('diff-unified-view').classList.remove('is-hidden');
    $('diff-split-view').classList.add('is-hidden');
  });

  // ============================================================
  // PREVIEW & WAF CONSOLE
  // ============================================================
  function renderPreviewAndWaf(proj) {
    renderWafEvents(proj.wafEvents || []);
  }

  function renderWafEvents(events) {
    const log = $('waf-log');
    clearEl(log);
    if (!events || events.length === 0) {
      log.appendChild(makeEl('div', 'timeline-empty', 'No WAF probes recorded yet.'));
      return;
    }
    for (const ev of events.slice(0, 20)) {
      const row = makeEl('div', 'waf-log-row');
      row.textContent = `[${ev.status}] ${ev.rule} (${ev.source}) — ${ev.vector || ev.target}`;
      log.appendChild(row);
    }
  }

  $('btn-check-zero-bytes').addEventListener('click', async () => {
    if (!state.activeProject) return;
    const res = await fetch(`/api/sites/${encodeURIComponent(state.activeProject.id)}/payload`, {
      credentials: 'same-origin'
    });
    const text = await res.text();
    const bar = $('edge-probe-bar');
    if (res.status === 403 && text.length === 0) {
      bar.textContent = `HTTP 403 · X-Pioneer-Protected-Bytes: 0 · Payload physically withheld (${text.length} bytes received).`;
    } else if (res.status === 200) {
      bar.textContent = `HTTP 200 · Token verified (or gate disabled) · Delivered ${text.length} bytes.`;
    } else {
      bar.textContent = `HTTP ${res.status} · Received ${text.length} bytes.`;
    }
  });

  $('btn-unlock-preview').addEventListener('click', async () => {
    if (!state.activeProject) return;
    const data = await apiJson(`/api/sites/${encodeURIComponent(state.activeProject.id)}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ageConfirmed: true, consentAccepted: true, birthYear: 1995 })
    });
    $('edge-probe-bar').textContent = `Token minted (${data.tokenPreview}). Reloading unlocked preview…`;
    $('deployed-preview-frame').src = `${state.activeProject.deployedUrl}?unlocked=${Date.now()}`;
  });

  $('btn-revoke-preview').addEventListener('click', async () => {
    if (!state.activeProject) return;
    await apiJson(`/api/sites/${encodeURIComponent(state.activeProject.id)}/revoke`, { method: 'POST' });
    $('edge-probe-bar').textContent = 'Token revoked. Preview locked at HTTP 403 (0 protected bytes).';
    $('deployed-preview-frame').src = `${state.activeProject.deployedUrl}?locked=${Date.now()}`;
  });

  async function fireWafProbe({ payload = '', userAgent = '' }) {
    if (!state.activeProject) return;
    const res = await fetch(`/api/sites/${encodeURIComponent(state.activeProject.id)}/probe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: state.activeProject.deployedUrl,
        payload,
        userAgent
      })
    });
    const data = await res.json();
    const box = $('waf-verdict-box');
    box.className = `waf-verdict ${data.allowed ? 'is-pass' : 'is-blocked'}`;
    box.textContent = `HTTP ${res.status} · ${data.action} · ${data.rule} — ${data.reason}`;
    if (data.wafEvents) renderWafEvents(data.wafEvents);
  }

  document.querySelectorAll('[data-waf-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = btn.getAttribute('data-waf-preset');
      if (preset === 'sqli') fireWafProbe({ payload: "' OR 1=1--" });
      else if (preset === 'xss') fireWafProbe({ payload: '<script>alert(1)</script>' });
      else if (preset === 'traversal') fireWafProbe({ payload: '../../etc/passwd' });
      else if (preset === 'bot') fireWafProbe({ payload: 'probe', userAgent: 'sqlmap/1.7' });
      else fireWafProbe({ payload: 'hello-world', userAgent: 'Mozilla/5.0' });
    });
  });

  $('btn-send-waf-probe').addEventListener('click', () => {
    fireWafProbe({ payload: $('waf-custom-payload').value });
  });

  // ============================================================
  // FILE UPLOAD / LANDING DOCK / DRAG & DROP / INGEST
  // ============================================================
  const dropzone = $('dropzone');
  const landingDropzone = $('landing-dropzone');
  const landingCodeInput = $('landing-code-input');
  const fileInput = $('file-input');

  $('btn-browse-files').addEventListener('click', () => fileInput.click());
  $('btn-landing-browse').addEventListener('click', () => fileInput.click());

  dropzone.addEventListener('dragover', (ev) => {
    ev.preventDefault();
    dropzone.classList.add('is-dragover');
  });
  dropzone.addEventListener('dragleave', () => dropzone.classList.remove('is-dragover'));
  dropzone.addEventListener('drop', (ev) => {
    ev.preventDefault();
    dropzone.classList.remove('is-dragover');
    if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length > 0) {
      setActiveView('workspace');
      handleSelectedFiles(ev.dataTransfer.files);
    }
  });

  landingDropzone.addEventListener('dragover', (ev) => {
    ev.preventDefault();
    landingDropzone.classList.add('is-dragover');
  });
  landingDropzone.addEventListener('dragleave', (ev) => {
    if (!landingDropzone.contains(ev.relatedTarget)) {
      landingDropzone.classList.remove('is-dragover');
    }
  });
  landingDropzone.addEventListener('drop', (ev) => {
    ev.preventDefault();
    landingDropzone.classList.remove('is-dragover');
    if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length > 0) {
      setActiveView('workspace', { pushHistory: false });
      switchTab('ingest');
      handleSelectedFiles(ev.dataTransfer.files);
    }
  });

  fileInput.addEventListener('change', () => {
    if (fileInput.files && fileInput.files.length > 0) {
      const files = fileInput.files;
      setActiveView('workspace', { pushHistory: false });
      switchTab('ingest');
      handleSelectedFiles(files);
      fileInput.value = '';
    }
  });

  function inferSnippetFile(rawCode) {
    const trimmed = rawCode.trim();
    if (/^<!doctype\b|<html\b|<head\b|<body\b|<main\b|<div\b|<script\b/i.test(trimmed)) {
      return { path: 'index.html', kind: 'html', content: rawCode };
    }
    if (/\binterface\s+[A-Z]|\btype\s+[A-Z]|:\s*(string|number|boolean|unknown|any)\b/.test(trimmed)) {
      return { path: 'app.ts', kind: 'ts', content: rawCode };
    }
    if (/^[.#@a-zA-Z*][^{}]*\{[^}]*:[^}]*\}/m.test(trimmed) && !/\b(const|let|var|function|import|export)\b/.test(trimmed)) {
      return { path: 'styles.css', kind: 'css', content: rawCode };
    }
    return { path: 'app.js', kind: 'js', content: rawCode };
  }

  async function scanFromLandingDock() {
    const snippet = landingCodeInput.value.trim();
    if (!snippet) {
      if (state.activeProject) {
        setActiveView('workspace', { pushHistory: false });
        switchTab('ingest');
      } else {
        openStarterWorkspace();
      }
      return;
    }

    const file = inferSnippetFile(landingCodeInput.value);
    state.editorFiles = [file];
    state.activeEditorPath = file.path;
    renderEditorTree();
    landingCodeInput.value = '';
    setActiveView('workspace', { pushHistory: false });
    switchTab('ingest');
    await ingestEditorFiles(file.path.replace(/\.\w+$/, ''));
  }

  $('btn-landing-scan').addEventListener('click', scanFromLandingDock);
  landingCodeInput.addEventListener('keydown', (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key === 'Enter') {
      ev.preventDefault();
      scanFromLandingDock();
    }
  });

  function currentPolicyPayload() {
    return {
      edgeConfig: {
        ageGateEnabled: $('policy-age-gate').checked,
        minimumAge: 18,
        requireConsent: true
      },
      fortifyConfig: {
        wafEnabled: $('policy-waf').checked,
        strictCsp: $('policy-csp').checked,
        hstsPreload: $('policy-csp').checked,
        blockBots: $('policy-waf').checked,
        corsPolicy: 'same-origin'
      },
      sandboxConfig: {
        ramGb: Number($('select-ram-gb').value),
        cpus: Number($('select-cpus').value)
      }
    };
  }

  async function handleSelectedFiles(fileList) {
    const files = Array.from(fileList);
    if (files.length === 1 && files[0].name.toLowerCase().endsWith('.zip')) {
      const zipFile = files[0];
      const buf = await zipFile.arrayBuffer();
      const specs = currentPolicyPayload().sandboxConfig;
      $('dropzone-status').textContent = `Uploading "${zipFile.name}" (${buf.byteLength} B) to security agent…`;
      const res = await fetch(
        `/api/projects/ingest?filename=${encodeURIComponent(zipFile.name)}&ramGb=${specs.ramGb}&cpus=${specs.cpus}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/zip' },
          body: buf
        }
      );
      const data = await res.json();
      if (!res.ok) {
        $('dropzone-status').textContent = `Upload failed: ${data.error}`;
        return;
      }
      unremoveProjectId(data.project.id);
      await loadProjects(data.project.id, { openWorkspace: true });
      subscribeToRun(data.runId, data.project.id);
      return;
    }

    const loadedFiles = [];
    for (const f of files) {
      const text = await f.text();
      loadedFiles.push({ path: f.name, content: text });
    }
    state.editorFiles = loadedFiles;
    state.activeEditorPath = loadedFiles[0].path;
    renderEditorTree();
    await ingestEditorFiles(files[0].name);
  }

  async function ingestEditorFiles(defaultName = 'pioneer-app') {
    saveActiveEditorBuffer();
    const policy = currentPolicyPayload();
    const data = await apiJson('/api/projects/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: defaultName,
        filename: state.editorFiles[0] ? state.editorFiles[0].path : 'index.html',
        files: state.editorFiles,
        ...policy
      })
    });
    unremoveProjectId(data.project.id);
    await loadProjects(data.project.id, { openWorkspace: true });
    subscribeToRun(data.runId, data.project.id);
  }

  $('btn-ingest-editor').addEventListener('click', () => {
    const baseName = state.editorFiles[0] ? state.editorFiles[0].path.replace(/\.\w+$/, '') : 'workspace-app';
    ingestEditorFiles(baseName);
  });

  // Run Security Agent on active project
  $('btn-run-agent').addEventListener('click', async () => {
    if (!state.activeProject) return;
    saveActiveEditorBuffer();
    const policy = currentPolicyPayload();
    await apiJson(`/api/projects/${encodeURIComponent(state.activeProject.id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(policy)
    });
    const res = await apiJson(`/api/projects/${encodeURIComponent(state.activeProject.id)}/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ files: state.editorFiles, sandboxConfig: policy.sandboxConfig })
    });
    subscribeToRun(res.runId, state.activeProject.id);
  });

  // ============================================================
  // SSE AGENT RUN STREAMING & TELEMETRY
  // ============================================================
  function resetStageBadges() {
    for (const num of ['01', '02', '03']) {
      const el = $(`stage-state-${num}`);
      el.textContent = 'IDLE';
      el.className = 'stage-state';
    }
  }

  function updateStageFromEvent(ev) {
    const map = { '01-SANITIZE': '01', '02-ENFORCE': '02', '03-FORTIFY': '03' };
    const key = map[ev.stage];
    if (!key) return;
    if (key === '02') {
      $('stage-state-01').textContent = 'PASS';
      $('stage-state-01').className = 'stage-state is-pass';
    }
    if (key === '03') {
      $('stage-state-01').textContent = 'PASS';
      $('stage-state-01').className = 'stage-state is-pass';
      $('stage-state-02').textContent = 'PASS';
      $('stage-state-02').className = 'stage-state is-pass';
    }
    const target = $(`stage-state-${key}`);
    if (ev.type === 'verdict' || ev.type === 'error') {
      target.textContent = ev.passed ? 'PASS' : 'FAIL';
      target.className = `stage-state ${ev.passed ? 'is-pass' : 'is-fail'}`;
    } else {
      target.textContent = 'RUN';
      target.className = 'stage-state is-running';
    }
  }

  function setRunStatusBadge(statusText) {
    const el = $('agent-run-status');
    el.textContent = statusText;
    el.className = 'mini-badge';
    if (statusText === 'COMPLETE') el.classList.add('badge-pass');
    else if (statusText === 'FAILED') el.classList.add('badge-fail');
    else if (statusText === 'RUNNING') el.classList.add('badge-warn');
  }

  function renderTelemetry(tel) {
    if (!tel) return;
    $('tel-container-id').textContent = tel.liveContainerId || tel.containerId || '—';
    if (tel.specs) {
      $('tel-assigned-cap').textContent = `${tel.specs.ramGb} GB / ${tel.specs.cpus} vCPU`;
    }
    if (tel.liveStats && tel.liveStats.memUsageRaw) {
      $('tel-mem-usage').textContent = `${tel.liveStats.memUsageRaw} (${tel.liveStats.memPercent}%)`;
      $('tel-cpu-exit').textContent = `${tel.liveStats.cpuPercent}% CPU · exit ${tel.staticExitCode ?? 0}`;
    } else if (tel.staticStats) {
      $('tel-mem-usage').textContent = `${tel.staticStats.memoryRssMb} MiB RSS`;
      $('tel-cpu-exit').textContent = `${tel.staticDurationMs}ms · exit ${tel.staticExitCode ?? 0}`;
    }
  }

  function appendTimelineEvent(ev, { record = true } = {}) {
    if (record) {
      state.activeRunEvents.push(ev);
    }
    const timeline = $('agent-timeline');
    if (timeline.querySelector('.timeline-empty')) clearEl(timeline);

    const isVerbose = state.appearance && state.appearance.timelineMode === 'verbose';
    const cls =
      (ev.passed === true ? 'timeline-event is-pass' : ev.passed === false ? 'timeline-event is-fail' : 'timeline-event') +
      (isVerbose ? ' is-verbose' : '');
    const card = makeEl('div', cls);

    const meta = makeEl('div', 'timeline-meta');
    const toolWrap = makeEl('span', 'timeline-tool');
    toolWrap.appendChild(makeEl('span', 'timeline-dot'));
    toolWrap.appendChild(makeEl('span', '', `${ev.stage} · ${ev.tool || ev.type}`));
    meta.appendChild(toolWrap);
    meta.appendChild(
      makeEl('span', 'timeline-time', ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : '')
    );

    const msg = makeEl('div', 'timeline-msg', ev.message);
    card.appendChild(meta);
    card.appendChild(msg);

    if (isVerbose) {
      const iso = ev.timestamp || '';
      const verdictTxt = ev.passed !== undefined ? ` · passed=${String(ev.passed)}` : '';
      card.appendChild(
        makeEl('div', 'timeline-verbose-meta', `${iso} · type=${ev.type || 'event'}${verdictTxt}`)
      );
      if (ev.data && typeof ev.data === 'object' && Object.keys(ev.data).length > 0) {
        card.appendChild(makeEl('pre', 'timeline-verbose-data', JSON.stringify(ev.data, null, 2)));
      }
    }

    timeline.appendChild(card);
    timeline.scrollTop = timeline.scrollHeight;

    updateStageFromEvent(ev);
    if (ev.data && (ev.data.containerId || ev.data.sandboxTelemetry)) {
      renderTelemetry(ev.data.sandboxTelemetry || ev.data);
    }
  }

  function rerenderTimeline() {
    if (!state.activeRunEvents || state.activeRunEvents.length === 0) return;
    clearEl($('agent-timeline'));
    for (const ev of state.activeRunEvents) {
      appendTimelineEvent(ev, { record: false });
    }
  }

  function renderRunSnapshot(run) {
    state.activeRunEvents = Array.isArray(run.events) ? run.events.slice() : [];
    clearEl($('agent-timeline'));
    resetStageBadges();
    setRunStatusBadge(run.status);
    for (const ev of state.activeRunEvents) {
      appendTimelineEvent(ev, { record: false });
    }
    renderTelemetry(run.sandboxTelemetry);
  }

  function subscribeToRun(runId, projectId) {
    if (state.activeEventSource) {
      state.activeEventSource.close();
      state.activeEventSource = null;
    }
    state.activeRunEvents = [];
    clearEl($('agent-timeline'));
    resetStageBadges();
    setRunStatusBadge('RUNNING');
    $('topbar-project-status').textContent = 'RUNNING';
    $('topbar-project-status').className = 'status-badge is-running';

    const es = new EventSource(`/api/runs/${encodeURIComponent(runId)}/events`);
    state.activeEventSource = es;

    es.addEventListener('agent', (msg) => {
      try {
        const ev = JSON.parse(msg.data);
        appendTimelineEvent(ev);
      } catch {}
    });

    es.addEventListener('done', async (msg) => {
      es.close();
      state.activeEventSource = null;
      try {
        const info = JSON.parse(msg.data);
        setRunStatusBadge(info.status);
      } catch {}
      await loadProjects(projectId, { openWorkspace: state.activeView === 'workspace' });
    });

    es.onerror = () => {
      es.close();
      state.activeEventSource = null;
    };
  }

  // Deploy to VPS
  $('btn-deploy-vps').addEventListener('click', async () => {
    if (!state.activeProject) return;
    const out = $('vps-deploy-output');
    out.classList.remove('is-hidden');
    out.textContent = 'Preparing VPS deployment package…';
    try {
      const res = await apiJson(`/api/projects/${encodeURIComponent(state.activeProject.id)}/deploy-vps`, {
        method: 'POST'
      });
      out.textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      out.textContent = `Deploy error: ${err.message}`;
    }
  });

  // Initialize Features Module (Attack Map, Red Code Markers, Audit Notes, Simple/Pro Mode)
  const featuresApi = window.PioneerFeatures
    ? window.PioneerFeatures.initFeatures({
        $,
        clearEl,
        makeEl,
        getActiveProject: () => state.activeProject,
        getEditorFiles: () => state.editorFiles,
        getActiveEditorPath: () => state.activeEditorPath,
        setActiveEditorFile: (filePath) => {
          saveActiveEditorBuffer();
          state.activeEditorPath = filePath;
          renderEditorTree();
        },
        openWorkspaceTab: (tabName) => switchTab(tabName),
        setActiveView,
        closeAllMenus,
        rerenderEditor: () => renderCodeHighlight($('code-editor').value)
      })
    : null;

  // Boot
  setActiveView(state.activeView, { pushHistory: false });
  Promise.all([loadCapabilities(), loadVpsConfig(), loadTemplates(), loadProjects(null, { openWorkspace: false })])
    .then(() => {
      recordHistory();
    })
    .catch((err) => {
      console.error('[Pioneer Studio] bootstrap error:', err);
    });
})();
