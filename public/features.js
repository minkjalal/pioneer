(function () {
  'use strict';

  const MODE_STORAGE_KEY = 'pioneer_ui_mode_v1';
  const MARKERS_STORAGE_KEY = 'pioneer_red_markers_v1';
  const TOOLTIPS_STORAGE_KEY = 'pioneer_tooltips_v1';
  const AUDIT_NOTES_STORAGE_KEY = 'pioneer_audit_notes_v1';

  const RULE_KNOWLEDGE = {
    'AST-EDGE-GATE': {
      title: 'Client-Side Age Gate Bypass',
      vector: 'DevTools Inspect',
      target: 'Restricted Storefront DOM',
      whatsWrong: 'Age verification lives only inside browser HTML/CSS instead of the server edge.',
      howHacked: 'Right-click → Inspect → delete the .age-gate element to bypass the lock in 2 seconds.',
      howFixed: 'Strips .age-gate from HTML and withholds 100% of page bytes (HTTP 403) until a signed edge token verifies.'
    },
    'AST-SECRET-VAULT': {
      title: 'Hardcoded Secret Exposure',
      vector: 'Public JS Bundle Leak',
      target: 'API Keys & Payment Secrets',
      whatsWrong: 'A private API key or credential literal is embedded directly in client-readable source code.',
      howHacked: 'Anyone can open View Source or DevTools Network tab and copy the live secret key.',
      howFixed: 'Extracts the secret into Pioneer’s AES-256-GCM encrypted vault and rewrites code to call vault.get(...).'
    },
    'AST-SQLI-PARAM': {
      title: 'SQL Injection Concatenation',
      vector: 'SQLi Query Payload',
      target: 'Database Records & Auth',
      whatsWrong: 'User-controlled input is stitched directly into a raw SQL query string.',
      howHacked: "Submitting `' OR 1=1--` alters the SQL logic to dump or modify every row in the table.",
      howFixed: 'Rewrites query concatenation/templates into parameterized placeholders (`?`) with bound argument arrays.'
    },
    'AST-XSS-SINK': {
      title: 'DOM XSS HTML Sink',
      vector: 'XSS Script Payload',
      target: 'Visitor Browser Session',
      whatsWrong: 'Untrusted input is assigned to innerHTML / outerHTML / insertAdjacentHTML.',
      howHacked: 'An attacker injects `<img onerror=...>` to steal visitor cookies or hijack actions.',
      howFixed: 'Rewrites HTML sinks to safe `.textContent = sanitize(...)` or `document.createTextNode(...)`.'
    },
    'AST-XSS-DOCWRITE': {
      title: 'Unsafe document.write() Sink',
      vector: 'DOM Script Injection',
      target: 'Document & Session Cookies',
      whatsWrong: 'Raw HTML strings are written directly into the document stream via document.write().',
      howHacked: 'Malicious query parameters passed into the string execute arbitrary JavaScript on load.',
      howFixed: 'Neutralizes `document.write()` into `document.body.append(document.createTextNode(sanitize(...)))`.'
    },
    'AST-XSS-HANDLER': {
      title: 'Inline HTML Event Handler',
      vector: 'Inline Script Execution',
      target: 'Page DOM & Strict CSP',
      whatsWrong: 'An HTML element executes inline JavaScript through an `on*` attribute (like `onclick`).',
      howHacked: 'Breaks strict Content-Security-Policy and creates easy injection footholds in templates.',
      howFixed: 'Quarantines inline `on*` attributes into inert `data-pioneer-blocked-*` markers.'
    },
    'AST-CSP-EXTERNAL': {
      title: 'Untrusted External Script',
      vector: 'Third-Party Supply Chain',
      target: 'Client Runtime & User Data',
      whatsWrong: 'The page loads executable JavaScript from an unverified external HTTP(S) origin.',
      howHacked: 'If the external domain is compromised, attackers gain full script execution inside your app.',
      howFixed: 'Quarantines untrusted external `<script src="...">` tags for strict `script-src` CSP compliance.'
    },
    'AST-CSP-INLINE': {
      title: 'Inline <script> Block',
      vector: 'CSP Policy Bypass',
      target: 'Browser Script Integrity',
      whatsWrong: 'An inline `<script>` block violates strict Content-Security-Policy isolation.',
      howHacked: 'Allowing inline scripts in CSP weakens protection against injected XSS payloads.',
      howFixed: 'Quarantines inline `<script>` blocks so the deployed site runs under strict `script-src` headers.'
    },
    'AST-CSRF-CREDS': {
      title: 'Over-Permissive Fetch Credentials',
      vector: 'Cross-Site Request Forgery',
      target: 'Authenticated API Endpoints',
      whatsWrong: '`fetch()` sends cookies across third-party origins via `credentials: "include"`.',
      howHacked: 'A malicious external site can trigger state-changing requests using the victim’s cookies.',
      howFixed: 'Restricts `fetch()` options to `credentials: "same-origin"` with explicit `mode: "cors"`.'
    },
    'AST-RCE-EVAL': {
      title: 'Dynamic eval() Code Execution',
      vector: 'Arbitrary Code Injection',
      target: 'Application Runtime',
      whatsWrong: 'Input is evaluated dynamically as executable JavaScript via `eval()`.',
      howHacked: 'Crafted strings execute arbitrary code with full access to application scope.',
      howFixed: 'Replaces `eval(...)` with safe data parsing (`JSON.parse(String(...))`).'
    },
    'AST-RCE-FUNCTION': {
      title: 'Dynamic new Function() Sink',
      vector: 'Dynamic Code Execution',
      target: 'Application Runtime',
      whatsWrong: '`new Function()` compiles strings into executable JavaScript at runtime.',
      howHacked: 'Any tainted argument lets attackers run arbitrary scripts inside the app.',
      howFixed: 'Blocks `new Function()` execution with an explicit guard stub.'
    },
    'AST-CSS-EXPR': {
      title: 'Legacy CSS expression() Sink',
      vector: 'CSS Script Injection',
      target: 'Stylesheet Rendering',
      whatsWrong: 'Stylesheet contains a legacy `expression(...)` dynamic evaluation rule.',
      howHacked: 'Legacy parsers can execute embedded script expressions during style layout.',
      howFixed: 'Strips `expression(...)` from CSS declarations in PostCSS AST.'
    },
    'AST-CSS-JSURL': {
      title: 'CSS javascript: URI',
      vector: 'Stylesheet URI Injection',
      target: 'Browser DOM Context',
      whatsWrong: 'A CSS `url(...)` value contains an executable `javascript:` scheme.',
      howHacked: 'Triggers script execution when evaluated in vulnerable browser contexts.',
      howFixed: 'Neutralizes `url(javascript:...)` inside PostCSS AST.'
    }
  };

  function explainFinding(finding) {
    const info = RULE_KNOWLEDGE[finding.rule] || {
      title: finding.rule || 'Security Exposure',
      vector: 'Malformed Input / Misconfiguration',
      target: 'Application Surface',
      whatsWrong: finding.detail || 'Potentially unsafe pattern detected in source file.',
      howHacked: 'An attacker can exploit unvalidated code paths or weak client checks.',
      howFixed: 'Pioneer AST engine rewrites the pattern and enforces perimeter edge protection.'
    };
    return {
      ...finding,
      ...info
    };
  }

  function quickScanFile(filePath, content) {
    const lines = String(content || '').split('\n');
    const found = [];
    lines.forEach((lineText, idx) => {
      const ln = idx + 1;
      if (/\bclass\s*=\s*['"][^'"]*\bage-gate\b/i.test(lineText)) {
        found.push({ file: filePath, line: ln, rule: 'AST-EDGE-GATE', severity: 'HIGH', detail: 'Client-side .age-gate overlay' });
      }
      if (/\bon(?:click|load|error|submit|mouseover|change)\s*=/i.test(lineText) && !/data-pioneer-blocked/i.test(lineText)) {
        found.push({ file: filePath, line: ln, rule: 'AST-XSS-HANDLER', severity: 'HIGH', detail: 'Inline HTML event handler' });
      }
      if (/<script\b[^>]*src\s*=\s*['"]https?:\/\//i.test(lineText)) {
        found.push({ file: filePath, line: ln, rule: 'AST-CSP-EXTERNAL', severity: 'HIGH', detail: 'Untrusted external <script>' });
      } else if (/<script\b(?![^>]*src=)/i.test(lineText)) {
        found.push({ file: filePath, line: ln, rule: 'AST-CSP-INLINE', severity: 'MEDIUM', detail: 'Inline <script> block' });
      }
      if (/(?:sk_live_|sk_test_|ghp_|AKIA|AIza|xoxb-)/.test(lineText)) {
        found.push({ file: filePath, line: ln, rule: 'AST-SECRET-VAULT', severity: 'CRITICAL', detail: 'Hardcoded secret literal' });
      }
      if (/\.(?:query|execute)\s*\([^)]*(?:\+|\$\{)/.test(lineText)) {
        found.push({ file: filePath, line: ln, rule: 'AST-SQLI-PARAM', severity: 'CRITICAL', detail: 'Dynamic SQL concatenation' });
      }
      if (/\.(?:innerHTML|outerHTML)\s*\+?=/i.test(lineText)) {
        found.push({ file: filePath, line: ln, rule: 'AST-XSS-SINK', severity: 'HIGH', detail: 'DOM HTML sink assignment' });
      }
      if (/\bdocument\.write(?:ln)?\s*\(/i.test(lineText)) {
        found.push({ file: filePath, line: ln, rule: 'AST-XSS-DOCWRITE', severity: 'HIGH', detail: 'document.write() XSS sink' });
      }
      if (/\beval\s*\(/i.test(lineText)) {
        found.push({ file: filePath, line: ln, rule: 'AST-RCE-EVAL', severity: 'CRITICAL', detail: 'Dynamic eval() call' });
      }
      if (/credentials\s*:\s*['"]include['"]/i.test(lineText)) {
        found.push({ file: filePath, line: ln, rule: 'AST-CSRF-CREDS', severity: 'MEDIUM', detail: 'fetch() credentials: "include"' });
      }
    });
    return found;
  }

  function loadBoolPref(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      if (raw === null) return fallback;
      return raw === 'true';
    } catch {
      return fallback;
    }
  }

  function loadUiMode() {
    try {
      return localStorage.getItem(MODE_STORAGE_KEY) === 'simple' ? 'simple' : 'pro';
    } catch {
      return 'pro';
    }
  }

  function loadAllAuditNotes() {
    try {
      const raw = localStorage.getItem(AUDIT_NOTES_STORAGE_KEY);
      const parsed = raw ? JSON.parse(raw) : {};
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      return {};
    }
  }

  function saveAllAuditNotes(map) {
    try {
      localStorage.setItem(AUDIT_NOTES_STORAGE_KEY, JSON.stringify(map));
    } catch {
      // ignore storage errors
    }
  }

  function createSvgEl(tag, attrs = {}) {
    const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k, v] of Object.entries(attrs)) {
      el.setAttribute(k, String(v));
    }
    return el;
  }

  function initFeatures(ctx) {
    const {
      $,
      clearEl,
      makeEl,
      getActiveProject,
      getEditorFiles,
      getActiveEditorPath,
      setActiveEditorFile,
      openWorkspaceTab,
      setActiveView,
      closeAllMenus
    } = ctx;

    const fState = {
      uiMode: loadUiMode(),
      redMarkers: loadBoolPref(MARKERS_STORAGE_KEY, true),
      beginnerTooltips: loadBoolPref(TOOLTIPS_STORAGE_KEY, loadUiMode() === 'simple'),
      attackMapOpen: false,
      attackPhase: 'before',
      selectedAttackIdx: 0,
      cycleIssueCursor: 0,
      popoverLine: null
    };

    function getActiveFindings() {
      const proj = getActiveProject();
      const editorFiles = getEditorFiles() || [];
      const matchesStored =
        proj &&
        Array.isArray(proj.files) &&
        editorFiles.length === proj.files.length &&
        editorFiles.every((ef, idx) => proj.files[idx] && ef.path === proj.files[idx].path && ef.content === proj.files[idx].content);
      if (matchesStored && proj.sanitized && Array.isArray(proj.sanitized.findings)) {
        return proj.sanitized.findings.map(explainFinding);
      }
      const live = [];
      for (const f of editorFiles) {
        live.push(...quickScanFile(f.path, f.content));
      }
      return live.map(explainFinding);
    }

    function getFindingsForFile(filePath) {
      const proj = getActiveProject();
      const editorFiles = getEditorFiles() || [];
      const activeFile = editorFiles.find((f) => f.path === filePath);
      const origFile = proj && Array.isArray(proj.files) ? proj.files.find((f) => f.path === filePath) : null;

      // Use real AST findings when buffer matches stored project file; otherwise live quick scan
      if (
        proj &&
        proj.sanitized &&
        Array.isArray(proj.sanitized.findings) &&
        activeFile &&
        origFile &&
        activeFile.content === origFile.content
      ) {
        return proj.sanitized.findings.filter((f) => f.file === filePath).map(explainFinding);
      }
      return activeFile ? quickScanFile(filePath, activeFile.content).map(explainFinding) : [];
    }

    // ------------------------------------------------------------
    // SIMPLE vs PRO MODE & BEGINNER TOOLTIPS
    // ------------------------------------------------------------
    function applyInterfaceMode() {
      const isSimple = fState.uiMode === 'simple';

      document.querySelectorAll('#seg-interface-mode .seg-btn').forEach((btn) => {
        btn.classList.toggle('is-active', btn.getAttribute('data-ui-mode') === fState.uiMode);
      });

      const redChk = $('chk-red-markers');
      const tipChk = $('chk-beginner-tooltips');
      if (redChk) redChk.checked = fState.redMarkers;
      if (tipChk) tipChk.checked = fState.beginnerTooltips;

      // Tabs
      const tabMap = isSimple
        ? { ingest: '1. Upload & Code', diff: '2. What Changed', preview: '3. Safe Preview' }
        : { ingest: 'Ingest & Code', diff: 'AST Diff & Vault', preview: 'Edge Preview & WAF' };
      document.querySelectorAll('.tab-btn[data-tab]').forEach((btn) => {
        const key = btn.getAttribute('data-tab');
        if (tabMap[key]) btn.textContent = tabMap[key];
      });

      // Engine Stages
      const stageTitles = isSimple
        ? { '01': 'Clean Unsafe Code', '02': 'Lock Access Gate', '03': 'Test Against Hackers' }
        : { '01': 'Sanitize', '02': 'Enforce', '03': 'Fortify' };
      for (const id of ['01', '02', '03']) {
        const titleEl = document.querySelector(`#stage-item-${id} .stage-info strong`);
        if (titleEl) titleEl.textContent = stageTitles[id];
      }

      // Policy labels
      const policyLabels = isSimple
        ? {
            'policy-label-age': 'Server-Side Age Lock',
            'policy-label-waf': 'Block SQL & XSS Attacks',
            'policy-label-csp': 'Browser Script Shield'
          }
        : {
            'policy-label-age': '0-Byte Age Gate (18+)',
            'policy-label-waf': 'Layer-7 WAF Scrubbing',
            'policy-label-csp': 'Strict CSP & HSTS'
          };
      for (const [id, text] of Object.entries(policyLabels)) {
        const el = $(id);
        if (el) el.textContent = text;
      }

      // Score readout
      updateScoreReadout();

      // Beginner Tooltips
      const tipEntries = [
        ['topbar-driver-chip', 'Runs your uploaded code inside a locked, resource-capped sandbox before publishing.'],
        ['topbar-tls-chip', 'Encrypts visitor traffic with modern TLS 1.3 so passwords and tokens cannot be snooped.'],
        ['policy-row-age', 'Holds back 100% of restricted page content on the server until a cryptographic age token verifies.'],
        ['policy-row-waf', 'Inspects incoming traffic at Layer-7 and blocks SQL injection, XSS, and scanner bots automatically.'],
        ['policy-row-csp', 'Stops unauthorized inline or external scripts from executing inside a visitor’s browser.']
      ];
      for (const [elId, tip] of tipEntries) {
        const el = $(elId);
        if (!el) continue;
        if (fState.beginnerTooltips) {
          el.setAttribute('title', tip);
          el.classList.add('has-beginner-tip');
        } else {
          el.removeAttribute('title');
          el.classList.remove('has-beginner-tip');
        }
      }
    }

    function updateScoreReadout() {
      const scoreEl = $('canvas-score-summary');
      if (!scoreEl) return;
      const proj = getActiveProject();
      const score = (proj && proj.sanitized && proj.sanitized.score) || { before: 100, after: 100 };
      const findings = getActiveFindings();

      clearEl(scoreEl);
      if (fState.uiMode === 'simple') {
        if (findings.length === 0) {
          scoreEl.appendChild(makeEl('span', 'score-after', 'Protected (0 Flaws)'));
        } else {
          scoreEl.appendChild(document.createTextNode(`High Risk (${findings.length} Flaws) → `));
          scoreEl.appendChild(makeEl('span', 'score-after', 'Protected (0 Flaws)'));
        }
      } else {
        scoreEl.appendChild(document.createTextNode(`Score ${score.before}/100 → `));
        scoreEl.appendChild(makeEl('span', 'score-after', `${score.after}/100`));
      }
    }

    function updateAuditBadge() {
      const badge = $('menu-audit-badge');
      if (!badge) return;
      const count = getActiveFindings().length;
      badge.textContent = String(count);
      badge.classList.toggle('is-hidden', count === 0);
    }

    // ------------------------------------------------------------
    // RED CODE MARKERS & CLICKABLE ISSUE POPOVER
    // ------------------------------------------------------------
    function closeMarkerPopover() {
      fState.popoverLine = null;
      const pop = $('marker-popover');
      if (pop) pop.classList.add('is-hidden');
    }

    function openMarkerPopover(finding, anchorEl) {
      const pop = $('marker-popover');
      if (!pop || !finding) return;
      fState.popoverLine = finding.line;

      $('popover-title').textContent = `${finding.file} : Line ${finding.line} — ${finding.title}`;
      $('popover-wrong').textContent = finding.whatsWrong;
      $('popover-hack').textContent = finding.howHacked;
      $('popover-fix').textContent = finding.howFixed;

      const stageRect = $('code-editor-stage').getBoundingClientRect();
      const anchorRect = anchorEl ? anchorEl.getBoundingClientRect() : stageRect;
      const topOffset = Math.max(8, Math.min(stageRect.height - 210, anchorRect.top - stageRect.top + 4));
      pop.style.top = `${topOffset}px`;
      pop.style.left = '54px';
      pop.classList.remove('is-hidden');
    }

    function renderEditorMarkers(source) {
      const gutter = $('code-editor-gutter');
      const issuesPill = $('editor-issues-pill');
      const filePath = getActiveEditorPath();
      const findings = fState.redMarkers ? getFindingsForFile(filePath) : [];
      const lineMap = new Map();
      for (const f of findings) {
        if (!lineMap.has(f.line)) lineMap.set(f.line, f);
      }

      if (issuesPill) {
        const allFileFindings = getFindingsForFile(filePath);
        const count = allFileFindings.length;
        issuesPill.textContent = `● ${count} ${count === 1 ? 'Issue' : 'Issues'}`;
        issuesPill.classList.toggle('has-issues', count > 0);
        issuesPill.classList.toggle('is-hidden', !fState.redMarkers && count === 0);
      }

      if (!gutter) return;
      clearEl(gutter);
      const lineCount = Math.max(1, String(source || '').split('\n').length);

      for (let ln = 1; ln <= lineCount; ln++) {
        const finding = lineMap.get(ln);
        const row = makeEl('div', `gutter-line${finding ? ' has-vuln' : ''}`);
        if (finding) {
          const dot = makeEl('button', 'gutter-dot-btn');
          dot.type = 'button';
          dot.title = `${finding.title} (Line ${ln})`;
          dot.setAttribute('aria-label', `Inspect issue on line ${ln}: ${finding.title}`);
          dot.addEventListener('click', (ev) => {
            ev.stopPropagation();
            openMarkerPopover(finding, dot);
          });
          row.appendChild(dot);
        } else {
          row.appendChild(makeEl('span', 'gutter-dot-spacer'));
        }
        row.appendChild(makeEl('span', 'gutter-num', String(ln)));
        gutter.appendChild(row);
      }

      syncGutterScroll();
    }

    function syncGutterScroll() {
      const editor = $('code-editor');
      const gutter = $('code-editor-gutter');
      if (editor && gutter) {
        gutter.scrollTop = editor.scrollTop;
      }
    }

    function getFlaggedLinesForActiveFile() {
      return getFindingsForFile(getActiveEditorPath());
    }

    function jumpToEditorLine(filePath, lineNum) {
      closeAttackMap();
      setActiveView('workspace', { pushHistory: false });
      openWorkspaceTab('ingest');
      if (filePath && filePath !== getActiveEditorPath()) {
        setActiveEditorFile(filePath);
      }

      const editor = $('code-editor');
      const layer = $('code-highlight-layer');
      if (!editor) return;

      const lineHeight = parseFloat(getComputedStyle(editor).lineHeight) || 20;
      const targetTop = Math.max(0, (Math.max(1, Number(lineNum) || 1) - 3) * lineHeight);
      editor.scrollTop = targetTop;
      if (layer) layer.scrollTop = targetTop;
      syncGutterScroll();

      // Move cursor to the target line
      const lines = editor.value.split('\n');
      let pos = 0;
      for (let i = 0; i < Math.min(lines.length, (Number(lineNum) || 1) - 1); i++) {
        pos += lines[i].length + 1;
      }
      editor.focus();
      editor.setSelectionRange(pos, pos + (lines[(Number(lineNum) || 1) - 1] || '').length);

      // Flash the popover for that line if markers are ON
      const match = getFindingsForFile(filePath || getActiveEditorPath()).find((f) => f.line === Number(lineNum));
      if (match && fState.redMarkers) {
        const gutterRow = $('code-editor-gutter') && $('code-editor-gutter').children[Math.max(0, match.line - 1)];
        const dot = gutterRow && gutterRow.querySelector('.gutter-dot-btn');
        openMarkerPopover(match, dot || editor);
      }
    }

    // ------------------------------------------------------------
    // INTERACTIVE ATTACK MAP FLOWCHART
    // ------------------------------------------------------------
    function drawConnectorLine(svg, x1, y1, x2, y2, kind) {
      const dx = Math.abs(x2 - x1) * 0.45;
      const d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
      const cls =
        kind === 'attack'
          ? 'am-connector is-attack'
          : kind === 'blocked'
            ? 'am-connector is-blocked'
            : 'am-connector is-safe';
      svg.appendChild(createSvgEl('path', { d, class: cls }));
    }

    function renderAttackMapConnectors() {
      const board = $('attack-map-board');
      const svg = $('attack-map-svg');
      if (!board || !svg) return;
      clearEl(svg);

      const boardRect = board.getBoundingClientRect();
      if (boardRect.width === 0 || boardRect.height === 0) return;

      svg.setAttribute('viewBox', `0 0 ${boardRect.width} ${boardRect.height}`);
      svg.setAttribute('width', String(boardRect.width));
      svg.setAttribute('height', String(boardRect.height));

      const relRight = (el) => {
        const r = el.getBoundingClientRect();
        return { x: r.right - boardRect.left, y: r.top + r.height / 2 - boardRect.top };
      };
      const relLeft = (el) => {
        const r = el.getBoundingClientRect();
        return { x: r.left - boardRect.left, y: r.top + r.height / 2 - boardRect.top };
      };

      const entryEl = $('am-node-entry');
      const shieldEl = $('am-node-shield');
      const targetEl = $('am-node-target');
      const vulnEls = Array.from(board.querySelectorAll('.am-vuln-card'));
      if (!entryEl || !targetEl) return;

      const entryOut = relRight(entryEl);
      const targetIn = relLeft(targetEl);

      if (fState.attackPhase === 'before') {
        for (const vEl of vulnEls) {
          const vIn = relLeft(vEl);
          const vOut = relRight(vEl);
          drawConnectorLine(svg, entryOut.x, entryOut.y, vIn.x, vIn.y, 'attack');
          drawConnectorLine(svg, vOut.x, vOut.y, targetIn.x, targetIn.y, 'attack');
        }
        if (vulnEls.length === 0) {
          drawConnectorLine(svg, entryOut.x, entryOut.y, targetIn.x, targetIn.y, 'safe');
        }
      } else if (shieldEl) {
        const shieldIn = relLeft(shieldEl);
        const shieldOut = relRight(shieldEl);
        drawConnectorLine(svg, entryOut.x, entryOut.y, shieldIn.x, shieldIn.y, vulnEls.length > 0 ? 'attack' : 'safe');
        for (const vEl of vulnEls) {
          const vIn = relLeft(vEl);
          drawConnectorLine(svg, shieldOut.x, shieldOut.y, vIn.x, vIn.y, 'blocked');
        }
        drawConnectorLine(svg, shieldOut.x, shieldOut.y, targetIn.x, targetIn.y, 'safe');
      }
    }

    function renderAttackMap() {
      const board = $('attack-map-board');
      const countPill = $('attack-map-count');
      const detailBox = $('attack-map-detail');
      if (!board) return;

      const findings = getActiveFindings();
      const visibleFindings = findings.slice(0, 6);
      const isAfter = fState.attackPhase === 'after';

      document.querySelectorAll('#seg-attack-phase .seg-btn').forEach((btn) => {
        btn.classList.toggle('is-active', btn.getAttribute('data-attack-phase') === fState.attackPhase);
      });

      if (countPill) {
        countPill.textContent = isAfter
          ? '0 Exposed · Blocked at Edge'
          : `${findings.length} Exposed Entry ${findings.length === 1 ? 'Point' : 'Points'}`;
        countPill.className = `mini-badge ${isAfter || findings.length === 0 ? 'badge-pass' : 'badge-fail'}`;
      }

      // Clear HTML columns (keep SVG element)
      board.querySelectorAll('.am-columns').forEach((n) => n.remove());
      const cols = makeEl('div', 'am-columns');

      // Column 1: Entry Node
      const colEntry = makeEl('div', 'am-col');
      const entryCard = makeEl('div', 'am-card am-entry-card');
      entryCard.id = 'am-node-entry';
      entryCard.appendChild(makeEl('span', 'am-kicker', 'ENTRY VECTOR'));
      entryCard.appendChild(makeEl('strong', 'am-title', 'Attacker / Browser'));
      const vectors = visibleFindings.length > 0
        ? Array.from(new Set(visibleFindings.map((f) => f.vector))).slice(0, 3).join(' · ')
        : 'Normal Visitor Traffic';
      entryCard.appendChild(makeEl('span', 'am-sub', vectors));
      colEntry.appendChild(entryCard);
      cols.appendChild(colEntry);

      // Column 2 (After mode): Pioneer Edge Shield
      if (isAfter) {
        const colShield = makeEl('div', 'am-col');
        const shieldCard = makeEl('div', 'am-card am-shield-card');
        shieldCard.id = 'am-node-shield';
        shieldCard.appendChild(makeEl('span', 'am-kicker', 'EDGE PERIMETER'));
        shieldCard.appendChild(makeEl('strong', 'am-title', 'Pioneer Edge Shield'));
        shieldCard.appendChild(makeEl('span', 'am-sub', '01 Sanitize · 02 Enforce · 03 Fortify'));
        shieldCard.appendChild(makeEl('span', 'am-shield-pill', 'BLOCKED · HTTP 403 / 0-Byte Gate'));
        colShield.appendChild(shieldCard);
        cols.appendChild(colShield);
      }

      // Column 3: Vulnerability Nodes
      const colVulns = makeEl('div', 'am-col am-col-vulns');
      if (visibleFindings.length === 0) {
        const cleanCard = makeEl('div', 'am-card am-clean-card');
        cleanCard.appendChild(makeEl('span', 'am-kicker', 'AST SCAN'));
        cleanCard.appendChild(makeEl('strong', 'am-title', '0 Vulnerabilities Detected'));
        cleanCard.appendChild(makeEl('span', 'am-sub', 'Clean baseline hardened by TLS 1.3 + CSP + WAF.'));
        colVulns.appendChild(cleanCard);
      } else {
        visibleFindings.forEach((f, idx) => {
          const isSelected = idx === fState.selectedAttackIdx;
          const card = makeEl(
            'button',
            `am-card am-vuln-card${isAfter ? ' is-neutralized' : ''}${isSelected ? ' is-selected' : ''}`
          );
          card.type = 'button';

          const top = makeEl('div', 'am-vuln-top');
          top.appendChild(makeEl('span', 'am-file-pill', `${f.file} : Line ${f.line}`));
          top.appendChild(makeEl('span', `am-pulse-dot${isAfter ? ' is-safe' : ''}`));
          card.appendChild(top);
          card.appendChild(makeEl('strong', 'am-title', f.title));
          card.appendChild(makeEl('span', 'am-sub', isAfter ? `Remediated · ${f.rule}` : f.howHacked));

          card.addEventListener('click', () => {
            fState.selectedAttackIdx = idx;
            renderAttackMap();
          });
          colVulns.appendChild(card);
        });
      }
      cols.appendChild(colVulns);

      // Column 4: Target Node
      const colTarget = makeEl('div', 'am-col');
      const targetCard = makeEl('div', `am-card am-target-card${isAfter || visibleFindings.length === 0 ? ' is-safe' : ''}`);
      targetCard.id = 'am-node-target';
      targetCard.appendChild(makeEl('span', 'am-kicker', isAfter ? 'FORTIFIED ASSET' : 'EXPOSED ASSET'));
      targetCard.appendChild(makeEl('strong', 'am-title', isAfter ? 'Protected Origin & Vault' : 'Exposed Asset'));
      const targets = visibleFindings.length > 0
        ? Array.from(new Set(visibleFindings.map((f) => f.target))).slice(0, 2).join(', ')
        : 'Storefront DOM & Static Assets';
      targetCard.appendChild(makeEl('span', 'am-sub', targets));
      colTarget.appendChild(targetCard);
      cols.appendChild(colTarget);

      board.appendChild(cols);

      // Bottom inspector strip
      if (detailBox) {
        clearEl(detailBox);
        const sel = visibleFindings[fState.selectedAttackIdx] || visibleFindings[0];
        if (!sel) {
          detailBox.appendChild(makeEl('div', 'am-detail-copy', 'Zero vulnerabilities detected in active project files.'));
        } else {
          const copy = makeEl('div', 'am-detail-copy');
          copy.appendChild(makeEl('strong', '', `${sel.file}:${sel.line} — ${sel.title}`));
          copy.appendChild(makeEl('span', '', isAfter ? sel.howFixed : `${sel.whatsWrong} ${sel.howHacked}`));
          detailBox.appendChild(copy);

          const jumpBtn = makeEl('button', 'btn btn-secondary btn-sm', 'Jump to Line in Code');
          jumpBtn.type = 'button';
          jumpBtn.id = 'btn-attack-jump-line';
          jumpBtn.addEventListener('click', () => jumpToEditorLine(sel.file, sel.line));
          detailBox.appendChild(jumpBtn);
        }
      }

      requestAnimationFrame(renderAttackMapConnectors);
    }

    function openAttackMap() {
      fState.attackMapOpen = true;
      setActiveView('workspace', { pushHistory: false });
      const view = $('attack-map-view');
      const wsView = $('workspace-view');
      if (view) view.classList.remove('is-hidden');
      if (wsView) wsView.classList.add('is-hidden');
      renderAttackMap();
    }

    function closeAttackMap() {
      fState.attackMapOpen = false;
      const view = $('attack-map-view');
      const wsView = $('workspace-view');
      if (view) view.classList.add('is-hidden');
      if (wsView) wsView.classList.remove('is-hidden');
    }

    // ------------------------------------------------------------
    // AUDIT NOTES & REPORT DRAWER
    // ------------------------------------------------------------
    function getProjectAuditKey() {
      const proj = getActiveProject();
      return (proj && proj.id) || 'unsaved-workspace';
    }

    function getProjectNotes() {
      const all = loadAllAuditNotes();
      return all[getProjectAuditKey()] || { general: '', issues: {} };
    }

    function setProjectIssueNote(issueKey, text) {
      const all = loadAllAuditNotes();
      const key = getProjectAuditKey();
      const curr = all[key] || { general: '', issues: {} };
      curr.issues = curr.issues || {};
      curr.issues[issueKey] = text;
      all[key] = curr;
      saveAllAuditNotes(all);
    }

    function setProjectGeneralNote(text) {
      const all = loadAllAuditNotes();
      const key = getProjectAuditKey();
      const curr = all[key] || { general: '', issues: {} };
      curr.general = text;
      all[key] = curr;
      saveAllAuditNotes(all);
    }

    function renderAuditDrawer() {
      const proj = getActiveProject();
      const findings = getActiveFindings();
      const notes = getProjectNotes();

      const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
      const warnCount = findings.length - criticalCount;
      const fixedCount = proj && proj.sanitized && proj.sanitized.stats ? proj.sanitized.stats.strippedCount || 0 : 0;
      const score = (proj && proj.sanitized && proj.sanitized.score) || { before: 100, after: 100 };

      $('audit-summary-counts').textContent = `${criticalCount} Critical · ${warnCount} Warnings · ${fixedCount} Fixed`;
      $('audit-summary-score').textContent = `${score.before}/100 → ${score.after}/100`;

      const list = $('audit-checklist');
      clearEl(list);
      if (findings.length === 0) {
        list.appendChild(makeEl('div', 'timeline-empty', 'Zero issues found in the current project.'));
      } else {
        findings.forEach((f, idx) => {
          const item = makeEl('div', 'audit-item');
          const head = makeEl('div', 'audit-item-head');
          head.appendChild(makeEl('span', 'mono-meta', `${idx + 1}. ${f.file} : Line ${f.line}`));
          head.appendChild(makeEl('span', `sev-pill sev-${f.severity}`, f.severity));
          item.appendChild(head);
          item.appendChild(makeEl('strong', 'audit-item-title', f.title));
          item.appendChild(makeEl('p', 'audit-item-desc', f.whatsWrong));

          const issueKey = `${f.file}:${f.line}:${f.rule}`;
          const noteInput = document.createElement('textarea');
          noteInput.className = 'audit-note-input';
          noteInput.rows = 2;
          noteInput.placeholder = 'Add your review note for this issue…';
          noteInput.value = (notes.issues && notes.issues[issueKey]) || '';
          noteInput.addEventListener('input', () => setProjectIssueNote(issueKey, noteInput.value));
          item.appendChild(noteInput);
          list.appendChild(item);
        });
      }

      const genEl = $('audit-general-notes');
      if (genEl) genEl.value = notes.general || '';
    }

    function openAuditDrawer() {
      renderAuditDrawer();
      const drawer = $('audit-notes-drawer');
      if (drawer) drawer.classList.remove('is-hidden');
    }

    function closeAuditDrawer() {
      const drawer = $('audit-notes-drawer');
      if (drawer) drawer.classList.add('is-hidden');
    }

    function buildMarkdownReport() {
      const proj = getActiveProject();
      const name = (proj && proj.name) || 'Workspace Project';
      const id = (proj && proj.id) || 'workspace';
      const score = (proj && proj.sanitized && proj.sanitized.score) || { before: 100, after: 100, gradeBefore: 'A+', gradeAfter: 'A+' };
      const findings = getActiveFindings();
      const notes = getProjectNotes();

      const lines = [
        `# Project Pioneer — Security Audit Report`,
        ``,
        `- **Project:** ${name} (\`${id}\`)`,
        `- **Generated:** ${new Date().toISOString()}`,
        `- **Score Delta:** ${score.before}/100 (${score.gradeBefore}) → ${score.after}/100 (${score.gradeAfter})`,
        `- **Total Issues:** ${findings.length}`,
        ``,
        `## Findings & Review Notes`,
        ``
      ];

      if (findings.length === 0) {
        lines.push('No vulnerabilities detected.');
      } else {
        findings.forEach((f, idx) => {
          const issueKey = `${f.file}:${f.line}:${f.rule}`;
          const userNote = (notes.issues && notes.issues[issueKey]) || '';
          lines.push(`### ${idx + 1}. ${f.title} (\`${f.severity}\` · \`${f.rule}\`)`);
          lines.push(`- **Location:** \`${f.file}\` (Line ${f.line})`);
          lines.push(`- **What's wrong:** ${f.whatsWrong}`);
          lines.push(`- **Exploit path:** ${f.howHacked}`);
          lines.push(`- **Pioneer fix:** ${f.howFixed}`);
          if (userNote.trim()) {
            lines.push(`- **Audit Note:** ${userNote.trim()}`);
          }
          lines.push('');
        });
      }

      if (notes.general && notes.general.trim()) {
        lines.push('## General Notes', '', notes.general.trim(), '');
      }

      return { filename: `${id}-audit-report.md`, content: lines.join('\n') };
    }

    function downloadMarkdownReport() {
      const { filename, content } = buildMarkdownReport();
      const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function printAuditReport() {
      const root = $('print-report-root');
      if (root) {
        clearEl(root);
        const proj = getActiveProject();
        const findings = getActiveFindings();
        const notes = getProjectNotes();
        const score = (proj && proj.sanitized && proj.sanitized.score) || { before: 100, after: 100 };

        root.appendChild(makeEl('h1', '', `Project Pioneer — Audit Report: ${(proj && proj.name) || 'Workspace'}`));
        root.appendChild(makeEl('p', '', `Score: ${score.before}/100 → ${score.after}/100 · Issues: ${findings.length} · ${new Date().toLocaleString()}`));
        findings.forEach((f, idx) => {
          const block = makeEl('div', 'print-issue-block');
          block.appendChild(makeEl('h3', '', `${idx + 1}. ${f.title} (${f.file}:${f.line} · ${f.severity})`));
          block.appendChild(makeEl('p', '', f.whatsWrong));
          const issueKey = `${f.file}:${f.line}:${f.rule}`;
          const note = notes.issues && notes.issues[issueKey];
          if (note) block.appendChild(makeEl('p', '', `Note: ${note}`));
          root.appendChild(block);
        });
        if (notes.general) {
          root.appendChild(makeEl('h2', '', 'General Notes'));
          root.appendChild(makeEl('p', '', notes.general));
        }
      }
      window.print();
    }

    // ------------------------------------------------------------
    // WIRE EVENTS
    // ------------------------------------------------------------
    document.querySelectorAll('#seg-interface-mode .seg-btn').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        const nextMode = btn.getAttribute('data-ui-mode') === 'simple' ? 'simple' : 'pro';
        fState.uiMode = nextMode;
        try { localStorage.setItem(MODE_STORAGE_KEY, nextMode); } catch {}
        if (nextMode === 'simple') {
          fState.beginnerTooltips = true;
          try { localStorage.setItem(TOOLTIPS_STORAGE_KEY, 'true'); } catch {}
        }
        applyInterfaceMode();
      });
    });

    if ($('chk-red-markers')) {
      $('chk-red-markers').addEventListener('change', (ev) => {
        fState.redMarkers = Boolean(ev.target.checked);
        try { localStorage.setItem(MARKERS_STORAGE_KEY, String(fState.redMarkers)); } catch {}
        if (!fState.redMarkers) closeMarkerPopover();
        ctx.rerenderEditor();
      });
    }

    if ($('chk-beginner-tooltips')) {
      $('chk-beginner-tooltips').addEventListener('change', (ev) => {
        fState.beginnerTooltips = Boolean(ev.target.checked);
        try { localStorage.setItem(TOOLTIPS_STORAGE_KEY, String(fState.beginnerTooltips)); } catch {}
        applyInterfaceMode();
      });
    }

    document.querySelectorAll('#menu-features-dropdown .menu-toggle-row').forEach((row) => {
      row.addEventListener('click', (ev) => ev.stopPropagation());
    });

    if ($('btn-attack-map-back')) {
      $('btn-attack-map-back').addEventListener('click', closeAttackMap);
    }

    document.querySelectorAll('#seg-attack-phase .seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        fState.attackPhase = btn.getAttribute('data-attack-phase') === 'after' ? 'after' : 'before';
        renderAttackMap();
      });
    });

    if ($('editor-issues-pill')) {
      $('editor-issues-pill').addEventListener('click', () => {
        const list = getFlaggedLinesForActiveFile();
        if (list.length === 0) return;
        const item = list[fState.cycleIssueCursor % list.length];
        fState.cycleIssueCursor++;
        jumpToEditorLine(item.file, item.line);
      });
    }

    if ($('btn-close-popover')) {
      $('btn-close-popover').addEventListener('click', closeMarkerPopover);
    }
    if ($('btn-popover-audit')) {
      $('btn-popover-audit').addEventListener('click', () => {
        closeMarkerPopover();
        openAuditDrawer();
      });
    }

    if ($('btn-close-audit')) $('btn-close-audit').addEventListener('click', closeAuditDrawer);
    if ($('audit-notes-drawer')) {
      $('audit-notes-drawer').addEventListener('click', (ev) => {
        if (ev.target === $('audit-notes-drawer')) closeAuditDrawer();
      });
    }
    if ($('audit-general-notes')) {
      $('audit-general-notes').addEventListener('input', (ev) => setProjectGeneralNote(ev.target.value));
    }
    if ($('btn-export-audit-md')) $('btn-export-audit-md').addEventListener('click', downloadMarkdownReport);
    if ($('btn-print-audit-pdf')) $('btn-print-audit-pdf').addEventListener('click', printAuditReport);

    window.addEventListener('resize', () => {
      if (fState.attackMapOpen) renderAttackMapConnectors();
    });

    document.addEventListener('click', (ev) => {
      if (!ev.target.closest('#marker-popover') && !ev.target.closest('.gutter-dot-btn') && !ev.target.closest('#editor-issues-pill')) {
        closeMarkerPopover();
      }
    });

    applyInterfaceMode();

    return {
      handleMenuAction(action) {
        if (action === 'open-attack-map') {
          closeAllMenus();
          openAttackMap();
          return true;
        }
        if (action === 'open-audit-notes') {
          closeAllMenus();
          openAuditDrawer();
          return true;
        }
        return false;
      },
      onProjectOrFilesChanged() {
        updateAuditBadge();
        updateScoreReadout();
        if (fState.attackMapOpen) renderAttackMap();
        if ($('audit-notes-drawer') && !$('audit-notes-drawer').classList.contains('is-hidden')) {
          renderAuditDrawer();
        }
      },
      onEditorRender(source) {
        renderEditorMarkers(source);
        updateAuditBadge();
      },
      syncGutterScroll,
      getFlaggedLineSet(filePath) {
        if (!fState.redMarkers) return new Set();
        return new Set(getFindingsForFile(filePath).map((f) => f.line));
      },
      closeOverlays() {
        closeMarkerPopover();
        closeAuditDrawer();
      },
      closeAttackMap
    };
  }

  window.PioneerFeatures = { initFeatures };
})();
