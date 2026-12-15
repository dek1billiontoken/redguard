// redguard Security Operations Console.
// Every value from the server is rendered strictly as text nodes (never raw HTML):
// request paths, user agents, and usernames in logs are attacker-controlled.
'use strict';

const I18N = {
  en: {
    loading: 'Loading…',
    ready: 'Ready',
    refresh: 'Refresh',
    rerun: 'Re-run host check',
    logout: 'Log out',
    langBtn: 'ไทย',
    aiChat: 'AI Chat',
    policiesBan: 'Policies & Ban',
    navDashboard: 'Dashboard',
    navChat: 'Chat',
    navEvents: 'Events & Attacks',
    navAlerts: 'Alerts',
    navPolicies: 'Rules & Policies',
    navTargets: 'Targets & Host',
    navTasks: 'Tasks',
    navToolExec: 'Tool Execution',
    navLlmRec: 'LLM Recording',
    navApprovals: 'Approval Records',
    navGovernance: 'Security Governance',
    navAssets: 'Assets',
    navAssetSync: 'Asset Sync',
    navWorkspace: 'Workspace',
    navNotifications: 'Notifications',
    navChatbot: 'Chat bot',
    navLogs: 'Logs',
    navSettings: 'System Settings',
    menuPreferences: 'Preferences',
    menuAutonomy: 'Autonomy & Guardrails',
    searchLabel: 'Search',
    menuThemeMode: 'Theme Mode',
    themeLight: 'Light',
    themeDark: 'Dark',
    themeSystem: 'System',
    menuSignOut: 'Sign out',
    kpiBans: 'Active Bans',
    kpiThreats: 'Runtime Threats',
    kpiHost: 'Host & Integrity',
    kpiTasks: 'Active Tasks',
    kpiTokens: 'LLM Token Usage',
    readOnly: 'Read-only dashboard: ban, unban, and policy edits are off.',
    ban: 'Ban',
    unban: 'Unban',
    isBanned: 'banned',
    confirmBan: 'Ban {ip} in jail "{jail}"?',
    confirmUnban: 'Lift the ban on {ip} in jail "{jail}"?',
    bannedOk: '{ip} banned in {jail}.',
    unbannedOk: 'Ban on {ip} lifted in {jail}.',
    settingsSaved: 'Saved to redguard.toml',
    sessionGone: 'Your session ended: log in again.',
    cantRead: 'Cannot read',
    noBans: 'No IP is banned in this jail.',
    notByRedguard: 'banned outside redguard',
    shellAlert: 'web shell answered',
    noData: 'No data yet.',
  },
  th: {
    loading: 'กำลังโหลด…',
    ready: 'พร้อมทำงาน',
    refresh: 'รีเฟรช',
    rerun: 'ตรวจเครื่องใหม่',
    logout: 'ออกจากระบบ',
    langBtn: 'EN',
    aiChat: 'แชท AI',
    policiesBan: 'นโยบาย & แบน IP',
    navDashboard: 'แดชบอร์ด',
    navChat: 'ห้องแชท AI',
    navEvents: 'เหตุการณ์ & การโจมตี',
    navAlerts: 'การแจ้งเตือน',
    navPolicies: 'กฎ & นโยบาย',
    navTargets: 'โฮสต์ & ความสมบูรณ์ไฟล์',
    navTasks: 'ภารกิจ Agent',
    navToolExec: 'ประวัติการใช้ Tool',
    navLlmRec: 'บันทึกการเรียก LLM',
    navApprovals: 'รายการรออนุมัติ',
    navGovernance: 'Guardrails ความปลอดภัย',
    navAssets: 'คลังทรัพย์สิน (Assets)',
    navAssetSync: 'ซิงค์ทรัพย์สิน (Asset Sync)',
    navWorkspace: 'ไฟล์ทำงาน (Workspace)',
    navNotifications: 'แจ้งเตือน Webhook',
    navChatbot: 'แชทบอท (Outbound)',
    navLogs: 'บันทึกการทำงาน (Logs)',
    navSettings: 'ตั้งค่าระบบ',
    menuPreferences: 'การตั้งค่า',
    menuAutonomy: 'โหมดอัตโนมัติ & Guardrails',
    searchLabel: 'ค้นหา',
    menuThemeMode: 'โหมดธีม',
    themeLight: 'สว่าง',
    themeDark: 'มืด',
    themeSystem: 'ตามระบบ',
    menuSignOut: 'ออกจากระบบ',
    kpiBans: 'IP ที่ถูกแบนอยู่',
    kpiThreats: 'ภัยคุกคามสด',
    kpiHost: 'ตรวจเครื่อง & ไฟล์',
    kpiTasks: 'ภารกิจ AI',
    kpiTokens: 'การใช้โทเคน LLM',
    readOnly: 'โหมดดูอย่างเดียว: ปิดการแบน ปลดแบน และแก้ไขนโยบาย',
    ban: 'แบน',
    unban: 'ปลดแบน',
    isBanned: 'แบนแล้ว',
    confirmBan: 'ยืนยันแบน {ip} ใน jail "{jail}"?',
    confirmUnban: 'ยืนยันปลดแบน {ip} ออกจาก jail "{jail}"?',
    bannedOk: 'แบน {ip} ใน {jail} แล้ว',
    unbannedOk: 'ปลดแบน {ip} ออกจาก {jail} แล้ว',
    settingsSaved: 'บันทึกการตั้งค่าลง redguard.toml แล้ว',
    sessionGone: 'เซสชันหมดอายุ: กำลังพากลับหน้าเข้าสู่ระบบ',
    cantRead: 'อ่านข้อมูลไม่ได้',
    noBans: 'ไม่มี IP ถูกแบนใน jail นี้',
    notByRedguard: 'ถูกแบนจากภายนอก redguard',
    shellAlert: 'web shell ตอบกลับ',
    noData: 'ยังไม่มีข้อมูล',
  },
};

let lang = localStorage.getItem('redguard.lang') ||
  ((navigator.language || '').toLowerCase().startsWith('th') ? 'th' : 'en');
let session = null;
let overview = null;
let guardCfg = null;
let agentState = null;
let adminState = null;
let activeThreadId = null;
let lastMsgSignature = '';
let agentFormHydrated = false;
let policyFormHydrated = false;
let adminFormHydrated = false;
let scopeFilter = 'all';
let workspaceCwd = '';
let renderedSkillsKey = '';
let overviewTimer = 0;
let agentPollTimer = 0;
let currentView = 'dashboard';
let searchQuery = '';

const get = (id) => document.getElementById(id);
const numFmt = new Intl.NumberFormat();

const VIEWS = [
  'dashboard', 'chat', 'events', 'alerts', 'policies', 'targets',
  'assets', 'asset-sync', 'workspace',
  'tasks', 'tool-exec', 'llm-rec', 'llm', 'agent', 'skill',
  'tools-view', 'mcp', 'approvals', 'governance',
  'notifications', 'chatbot', 'logs', 'settings',
];

function t(key, vars) {
  let s = (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key;
  for (const [k, v] of Object.entries(vars || {})) s = s.split('{' + k + '}').join(String(v));
  return s;
}

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function badge(level, label) {
  const lv = String(level || 'info').toLowerCase();
  return el('span', label || lv.toUpperCase(), 'badge ' + lv);
}

function pill(text, cls) {
  return el('span', text, 'pill' + (cls ? ' ' + cls : ''));
}

function cell(content, className) {
  const td = document.createElement('td');
  if (className) td.className = className;
  if (content instanceof Node) td.append(content);
  else td.textContent = content == null ? '' : String(content);
  return td;
}

function statusRow(label, badgeText, pillCls) {
  const li = document.createElement('li');
  li.append(el('span', label), pill(badgeText, pillCls));
  return li;
}

function decoded(s) {
  let out = String(s || '');
  for (let i = 0; i < 2; i++) {
    try { out = decodeURIComponent(out); } catch { break; }
  }
  return out;
}

function ago(ts) {
  if (!ts) return '';
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  const rtf = new Intl.RelativeTimeFormat(lang, { numeric: 'auto' });
  if (s < 60) return rtf.format(-s, 'second');
  if (s < 3600) return rtf.format(-Math.round(s / 60), 'minute');
  if (s < 86400) return rtf.format(-Math.round(s / 3600), 'hour');
  return rtf.format(-Math.round(s / 86400), 'day');
}

function shortTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleTimeString(lang, { hour12: false });
}

function toast(msg, bad) {
  document.querySelectorAll('.toast').forEach((n) => n.remove());
  const n = el('div', msg, 'toast' + (bad ? ' bad' : ''));
  n.setAttribute('role', 'status');
  document.body.append(n);
  setTimeout(() => n.remove(), bad ? 9000 : 4000);
}

async function api(path, body) {
  const opts = { credentials: 'same-origin', headers: {} };
  if (body !== undefined) {
    opts.method = 'POST';
    opts.headers['Content-Type'] = 'application/json';
    opts.headers['X-CSRF-Token'] = session ? session.csrf : '';
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(path, opts);
  if (r.status === 401) {
    toast(t('sessionGone'), true);
    setTimeout(() => { location.href = '/login'; }, 1200);
    throw new Error('session');
  }
  const v = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(v.error || ('HTTP ' + r.status));
  return v;
}

function setView(name) {
  if (!VIEWS.includes(name)) return;
  currentView = name;
  for (const v of VIEWS) {
    const sec = get('view-' + v);
    if (sec) sec.hidden = v !== name;
  }
  for (const btn of document.querySelectorAll('.nav-item[data-nav]')) {
    const active = btn.dataset.nav === name;
    btn.classList.toggle('active', active);
    // Keep the current page visible in the sidebar even if its group was collapsed.
    const group = btn.closest('.nav-group');
    if (active && group?.classList.contains('collapsed')) setNavGroupCollapsed(group, false);
  }
  if (name === 'workspace' && get('ws-list-body')?.textContent?.includes('Loading workspace')) {
    loadWorkspaceDir(workspaceCwd);
  }
  if (name === 'logs' || name === 'notifications' || name === 'chatbot' || name === 'settings' || name === 'assets' || name === 'asset-sync') {
    refreshAdminState();
  }
}

function applyI18nLabels() {
  document.documentElement.lang = lang;
  for (const node of document.querySelectorAll('[data-i18n]')) {
    const k = node.dataset.i18n;
    if (k) node.textContent = t(k);
  }
  for (const navBtn of document.querySelectorAll('.nav-item[data-nav]')) {
    const label = navBtn.querySelector('span:not(.nav-count):not(.nav-pill)')?.textContent?.trim();
    if (label) navBtn.title = label;
  }
  if (get('refresh-btn')) get('refresh-btn').title = t('refresh');
  if (get('lang-btn')) get('lang-btn').textContent = t('langBtn');
  if (get('open-chat-btn')) {
    const span = get('open-chat-btn').querySelector('span');
    if (span) span.textContent = t('aiChat');
  }
  if (get('rerun-doctor-btn')) get('rerun-doctor-btn').textContent = t('rerun');
  if (get('targets-rerun-btn')) get('targets-rerun-btn').textContent = t('rerun');
  if (get('readonly-banner')) get('readonly-banner').textContent = t('readOnly');
}

function canAct() {
  return session && !session.read_only;
}

function bannedSet() {
  const s = new Set();
  for (const j of (overview && overview.jails) || []) {
    for (const b of j.bans || []) s.add(b.ip);
  }
  return s;
}

async function banAction(kind, ip, jail, reason) {
  const ask = kind === 'ban' ? t('confirmBan', { ip, jail }) : t('confirmUnban', { ip, jail });
  if (!confirm(ask)) return false;
  try {
    await api('/api/' + kind, { ip, jail, reason: reason || '' });
    toast(kind === 'ban' ? t('bannedOk', { ip, jail }) : t('unbannedOk', { ip, jail }));
    await loadOverview(true);
    return true;
  } catch (e) {
    if (e.message !== 'session') toast(e.message, true);
    return false;
  }
}

function banButton(ip, jail, reason, banned) {
  if (banned.has(ip)) return badge('ok', t('isBanned'));
  if (!canAct()) return el('span', 'read-only', 'muted');
  const b = el('button', t('ban'), 'small');
  b.type = 'button';
  b.addEventListener('click', () => banAction('ban', ip, jail, reason));
  return b;
}

// ---- Overview & Runtime Views ---------------------------------------------

function renderChart(buckets, sevTotals) {
  const total = sevTotals.critical + sevTotals.high + sevTotals.medium + sevTotals.low;
  if (get('chart-total')) get('chart-total').textContent = numFmt.format(total);
  const bars = get('severity-bars');
  if (bars) {
    const max = Math.max(1, sevTotals.critical, sevTotals.high, sevTotals.medium, sevTotals.low);
    const items = [
      ['critical', sevTotals.critical],
      ['high', sevTotals.high],
      ['medium', sevTotals.medium],
      ['low', sevTotals.low],
    ];
    bars.replaceChildren(...items.map(([lv, count]) => {
      const li = document.createElement('li');
      const prog = document.createElement('progress');
      prog.max = max;
      prog.value = count;
      li.append(badge(lv), prog, el('span', numFmt.format(count)));
      return li;
    }));
  }

  const box = get('threat-chart');
  if (!box) return;
  if (!buckets.length) {
    box.replaceChildren(el('p', 'No telemetry signals yet', 'empty-state muted'));
    return;
  }
  const ns = 'http://www.w3.org/2000/svg';
  const w = 640;
  const h = 180;
  const pad = { t: 14, r: 16, b: 28, l: 34 };
  const plotW = w - pad.l - pad.r;
  const plotH = h - pad.t - pad.b;
  const maxVal = Math.max(1, ...buckets.map((b) => b.critical + b.high + b.medium + b.low));
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${w} ${h}`);

  for (let i = 0; i <= 3; i++) {
    const y = pad.t + (plotH * i) / 3;
    const line = document.createElementNS(ns, 'line');
    line.setAttribute('x1', String(pad.l));
    line.setAttribute('x2', String(w - pad.r));
    line.setAttribute('y1', String(y));
    line.setAttribute('y2', String(y));
    line.setAttribute('stroke', '#e2e8f0');
    line.setAttribute('stroke-dasharray', i === 3 ? '' : '3 3');
    svg.append(line);
  }

  const colors = { critical: '#dc2626', high: '#ea580c', medium: '#d97706', low: '#2563eb' };
  const slot = plotW / buckets.length;
  const barW = Math.min(46, Math.max(16, slot * 0.48));
  buckets.forEach((b, idx) => {
    const x = pad.l + idx * slot + (slot - barW) / 2;
    let yCur = pad.t + plotH;
    for (const lv of ['low', 'medium', 'high', 'critical']) {
      const val = b[lv] || 0;
      if (!val) continue;
      const bh = (val / maxVal) * plotH;
      yCur -= bh;
      const rect = document.createElementNS(ns, 'rect');
      rect.setAttribute('x', String(x));
      rect.setAttribute('y', String(yCur));
      rect.setAttribute('width', String(barW));
      rect.setAttribute('height', String(Math.max(2, bh)));
      rect.setAttribute('rx', '2');
      rect.setAttribute('fill', colors[lv]);
      const title = document.createElementNS(ns, 'title');
      title.textContent = `${b.label}: ${lv} ${val}`;
      rect.append(title);
      svg.append(rect);
    }
    const lbl = document.createElementNS(ns, 'text');
    lbl.setAttribute('x', String(x + barW / 2));
    lbl.setAttribute('y', String(h - 8));
    lbl.setAttribute('text-anchor', 'middle');
    lbl.setAttribute('font-size', '10');
    lbl.setAttribute('fill', '#64748b');
    lbl.textContent = b.label;
    svg.append(lbl);
  });
  box.replaceChildren(svg);
}

function scopeAllowsSource(source, detailText) {
  if (!scopeFilter || scopeFilter === 'all') return true;
  const s = String(source || '').toLowerCase();
  const d = String(detailText || '').toLowerCase();
  if (scopeFilter.startsWith('src:')) {
    const key = scopeFilter.slice(4).toLowerCase();
    return s === key || s.startsWith(key + ':') || d.includes(key);
  }
  if (scopeFilter.startsWith('asset:')) {
    const targetName = scopeFilter.slice(6).toLowerCase();
    return s.includes(targetName) || d.includes(targetName);
  }
  return true;
}

function hydrateScopeOptions() {
  const sel = get('scope-filter');
  if (!sel) return;
  const prev = sel.value || scopeFilter || 'all';
  const opts = [
    { value: 'all', label: 'All targets · Every guard view' },
    { value: 'src:web-watch', label: 'web-watch · Access Log' },
    { value: 'src:ssh-watch', label: 'ssh-watch · SSH / Auth' },
    { value: 'src:doctor', label: 'doctor · Host Hardening' },
    { value: 'src:fim', label: 'fim · File Integrity' },
    { value: 'src:webshell', label: 'webshell-scan · Web Roots' },
    { value: 'src:self-check', label: 'self-check · Binary Integrity' },
  ];
  const seen = new Set(opts.map((o) => o.value));
  for (const a of adminState?.asset_sync?.assets || []) {
    if (a.kind === 'host' || a.kind === 'jail' || a.kind === 'component' || a.kind === 'log') {
      const val = `asset:${a.name}`;
      if (!seen.has(val)) {
        seen.add(val);
        opts.push({ value: val, label: `${a.kind}: ${a.name}` });
      }
    }
  }
  sel.replaceChildren(...opts.map((o) => {
    const opt = document.createElement('option');
    opt.value = o.value;
    opt.textContent = o.label;
    return opt;
  }));
  if (opts.some((o) => o.value === prev)) {
    sel.value = prev;
    scopeFilter = prev;
  } else {
    sel.value = 'all';
    scopeFilter = 'all';
  }
  if (get('assets-filter-pill')) {
    const activeLbl = opts.find((o) => o.value === scopeFilter)?.label || 'All targets';
    get('assets-filter-pill').textContent = `Scope: ${activeLbl}`;
  }
  const activeOpt = opts.find((o) => o.value === scopeFilter) || opts[0];
  if (get('scope-switcher-title')) {
    get('scope-switcher-title').textContent = (activeOpt?.label || 'All targets').split('·')[0].trim();
  }
  const popList = get('scope-popover-list');
  if (popList) {
    popList.replaceChildren(...opts.map((o) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'scope-opt-btn';
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-selected', String(o.value === scopeFilter));
      btn.dataset.scopeVal = o.value;
      btn.textContent = o.label;
      if (o.value === scopeFilter) {
        const chk = document.createElement('span');
        chk.textContent = '✓';
        btn.append(chk);
      }
      return btn;
    }));
  }
}

function buildAlertsList() {
  if (!overview) return [];
  const alerts = [];
  const banned = bannedSet();
  const webOff = (overview.web && overview.web.ok) ? (overview.web.offenders || []) : [];
  for (const o of webOff) {
    const isCrit = o.webshell || (o.kinds && (o.kinds.honeypot > 0 || o.kinds.sqli > 0 || o.kinds.injection > 0));
    alerts.push({
      severity: isCrit ? 'critical' : 'high',
      source: 'web-watch',
      subject: o.ip,
      detail: `${o.requests} req · ${o.reason || Object.keys(o.kinds || {}).join(', ')}`,
      ip: o.ip,
      jail: session?.jails?.[0] || 'redguard',
      banned: banned.has(o.ip),
      nav: 'events',
    });
  }
  const sshOff = (overview.ssh && overview.ssh.ok) ? (overview.ssh.offenders || []) : [];
  for (const o of sshOff) {
    alerts.push({
      severity: o.failures >= 15 ? 'critical' : 'high',
      source: 'ssh-watch',
      subject: o.ip,
      detail: `${o.failures} failed logins (${(o.users || []).slice(0, 4).join(', ')})`,
      ip: o.ip,
      jail: session?.jails?.includes('sshd') ? 'sshd' : (session?.jails?.[0] || 'sshd'),
      banned: banned.has(o.ip),
      nav: 'events',
    });
  }
  for (const c of (overview.doctor && overview.doctor.checks) || []) {
    if (c.level === 'high' || c.level === 'warn') {
      alerts.push({
        severity: c.level === 'high' ? 'critical' : 'medium',
        source: 'doctor:' + c.area,
        subject: c.message,
        detail: c.fix ? 'Fix: ' + c.fix : 'Host hardening check',
        nav: 'targets',
      });
    }
  }
  if (overview.fim && overview.fim.ok && !overview.fim.clean) {
    const ch = overview.fim.changes || {};
    for (const p of ch.modified || []) {
      alerts.push({ severity: 'critical', source: 'fim', subject: p, detail: 'File modified since baseline', nav: 'targets' });
    }
    for (const p of ch.added || []) {
      alerts.push({ severity: 'high', source: 'fim', subject: p, detail: 'File added since baseline', nav: 'targets' });
    }
    for (const p of ch.removed || []) {
      alerts.push({ severity: 'medium', source: 'fim', subject: p, detail: 'File removed since baseline', nav: 'targets' });
    }
  }
  if (overview.webshell && overview.webshell.ok) {
    for (const f of overview.webshell.findings || []) {
      alerts.push({
        severity: 'critical',
        source: 'webshell-scan',
        subject: f.path,
        detail: (f.reasons || []).join(', '),
        nav: 'targets',
      });
    }
  }
  if (overview.self_check && overview.self_check.ok === false) {
    alerts.push({
      severity: 'critical',
      source: 'self-check',
      subject: overview.self_check.exe?.path || 'redguard',
      detail: overview.self_check.error || 'Binary/config integrity or permissions check failed',
      nav: 'targets',
    });
  }
  return alerts.filter((a) => scopeAllowsSource(a.source, `${a.subject} ${a.detail}`));
}

function renderOverview() {
  if (!overview) return;
  hydrateScopeOptions();
  const term = searchQuery.trim().toLowerCase();
  const matchTerm = (txt) => !term || String(txt || '').toLowerCase().includes(term);
  const showWeb = scopeAllowsSource('web-watch', overview.web?.log || '');
  const showSsh = scopeAllowsSource('ssh-watch', overview.ssh?.log || '');
  const showDoc = scopeAllowsSource('doctor', overview.host || '');
  const showFim = scopeAllowsSource('fim', overview.fim?.baseline || '');
  const showShells = scopeAllowsSource('webshell', (overview.webshell?.roots || []).join(' '));

  if (get('sidebar-host')) get('sidebar-host').textContent = overview.host || 'localhost';
  if (get('sidebar-scope-sub')) {
    const hostTxt = overview.host || 'localhost';
    get('sidebar-scope-sub').textContent = overview.enforce
      ? `${hostTxt} · Enforce Mode`
      : `${hostTxt} · Report-Only`;
  }
  if (get('brand-mode-badge')) {
    const isAuto = agentState?.governance?.autonomous_mode ?? true;
    get('brand-mode-badge').textContent = overview.read_only
      ? 'READ-ONLY'
      : (isAuto ? 'AUTO' : (overview.enforce ? 'ENFORCE' : 'GUARD'));
  }
  if (get('readonly-banner')) get('readonly-banner').hidden = !overview.read_only;
  if (get('dashboard-subtitle')) {
    const tStr = overview.time ? new Date(overview.time * 1000).toLocaleTimeString(lang) : '';
    const scopeNote = scopeFilter === 'all' ? 'all targets' : `filter=${scopeFilter.replace(/^(src:|asset:)/, '')}`;
    get('dashboard-subtitle').textContent = `${overview.host} · ${scopeNote} · updated ${tStr}`;
  }

  const jails = (overview.jails || []).filter((j) => scopeAllowsSource(`fail2ban:${j.jail}`, `fail2ban:${j.jail}`));
  const totalBans = jails.reduce((n, j) => n + (j.bans ? j.bans.length : 0), 0);
  const webTotal = showWeb && overview.web && overview.web.ok ? overview.web.total : 0;
  const sshTotal = showSsh && overview.ssh && overview.ssh.ok ? overview.ssh.total : 0;
  const shellsOnDisk = showShells && overview.webshell && overview.webshell.ok ? overview.webshell.total : 0;
  const doc = showDoc && overview.doctor ? overview.doctor : { high: 0, warn: 0, skipped: 0, checks: [] };
  const fimCh = showFim && overview.fim && overview.fim.ok && !overview.fim.clean
    ? ((overview.fim.changes?.added?.length || 0) + (overview.fim.changes?.modified?.length || 0) + (overview.fim.changes?.removed?.length || 0))
    : 0;

  if (get('kpi-bans')) get('kpi-bans').textContent = numFmt.format(totalBans);
  if (get('kpi-bans-sub')) get('kpi-bans-sub').textContent = `${jails.length} fail2ban jail(s) · enforce=${overview.enforce ? 'on' : 'off'}`;

  if (get('kpi-threats')) get('kpi-threats').textContent = numFmt.format(webTotal + sshTotal + shellsOnDisk);
  if (get('kpi-threats-sub')) {
    get('kpi-threats-sub').replaceChildren(
      el('span', `Web ${webTotal}`, 'sev-c'),
      el('span', `SSH ${sshTotal}`, 'sev-h'),
      el('span', `Shells ${shellsOnDisk}`, 'sev-m'),
    );
  }

  if (get('kpi-host')) get('kpi-host').textContent = numFmt.format((doc.high || 0) + (doc.warn || 0) + fimCh);
  if (get('kpi-host-sub')) {
    get('kpi-host-sub').textContent = `High ${doc.high || 0} · Warn ${doc.warn || 0} · FIM ${overview.fim ? (fimCh ? fimCh + ' changed' : 'clean') : 'off'}`;
  }

  // Alerts & sidebar counts
  const alerts = buildAlertsList().filter((a) => matchTerm(a.source + ' ' + a.subject + ' ' + a.detail));
  const sevCounts = {
    critical: alerts.filter((a) => a.severity === 'critical').length,
    high: alerts.filter((a) => a.severity === 'high').length,
    medium: alerts.filter((a) => a.severity === 'medium').length,
    low: totalBans,
  };
  const buckets = [
    { label: 'Web', critical: (overview.web?.offenders || []).filter((o) => o.webshell || o.kinds?.sqli || o.kinds?.honeypot).length, high: (overview.web?.offenders || []).filter((o) => !(o.webshell || o.kinds?.sqli || o.kinds?.honeypot)).length, medium: 0, low: 0 },
    { label: 'SSH', critical: (overview.ssh?.offenders || []).filter((o) => o.failures >= 15).length, high: (overview.ssh?.offenders || []).filter((o) => o.failures < 15).length, medium: 0, low: 0 },
    { label: 'Host', critical: doc.high || 0, high: 0, medium: doc.warn || 0, low: 0 },
    { label: 'FIM', critical: overview.fim?.changes?.modified?.length || 0, high: overview.fim?.changes?.added?.length || 0, medium: overview.fim?.changes?.removed?.length || 0, low: 0 },
    { label: 'Shells', critical: shellsOnDisk, high: 0, medium: 0, low: 0 },
    { label: 'Bans', critical: 0, high: 0, medium: 0, low: totalBans },
  ];
  renderChart(buckets, sevCounts);

  if (get('nav-events-count')) get('nav-events-count').textContent = numFmt.format(webTotal + sshTotal);
  if (get('nav-alerts-count')) get('nav-alerts-count').textContent = numFmt.format(alerts.length);
  if (get('nav-targets-count')) get('nav-targets-count').textContent = numFmt.format((doc.high || 0) + (doc.warn || 0) + fimCh + shellsOnDisk);

  // Top Alerts card on Dashboard
  const dashAlerts = get('dash-alerts');
  if (dashAlerts) {
    dashAlerts.replaceChildren(...(alerts.length ? alerts.slice(0, 6).map((a) => {
      const li = document.createElement('li');
      const row = el('div', null, 'feed-row');
      const btn = el('button', a.subject, 'text-button');
      btn.type = 'button';
      btn.addEventListener('click', () => setView(a.nav));
      row.append(btn, badge(a.severity));
      li.append(row, el('div', `${a.source} · ${a.detail}`, 'feed-meta'));
      return li;
    }) : [el('li', 'No active alerts detected', 'empty-state muted')]));
  }

  // Threat Distribution card
  const threatDist = get('dash-threat-dist');
  if (threatDist) {
    const kindMap = new Map();
    for (const o of (overview.web?.offenders || [])) {
      for (const [k, v] of Object.entries(o.kinds || {})) {
        kindMap.set(k, (kindMap.get(k) || 0) + Number(v || 0));
      }
      if (o.burst >= 20) kindMap.set('burst', (kindMap.get('burst') || 0) + 1);
    }
    if (sshTotal > 0) kindMap.set('ssh-brute', sshTotal);
    const rows = [...kindMap.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
    threatDist.replaceChildren(...(rows.length ? rows.map(([k, n]) => {
      const li = document.createElement('li');
      const row = el('div', null, 'feed-row');
      row.append(el('span', k), el('strong', numFmt.format(n)));
      li.append(row);
      return li;
    }) : [el('li', 'No attack vectors seen', 'empty-state muted')]));
  }

  // Jails Distribution card
  const jailDist = get('dash-jails-dist');
  if (jailDist) {
    jailDist.replaceChildren(...(jails.length ? jails.map((j) => {
      const li = document.createElement('li');
      const row = el('div', null, 'feed-row');
      if (j.ok) {
        row.append(el('span', j.jail, 'mono'), pill(`${(j.bans || []).length} banned`, (j.bans || []).length ? 'warn' : 'ok'));
      } else {
        row.append(el('span', j.jail, 'mono'), pill('unavailable', 'bad'));
      }
      li.append(row);
      return li;
    }) : [el('li', 'No fail2ban jails configured', 'empty-state muted')]));
  }

  // Activity feed fallback (if no tool executions yet, show audit actions)
  if (get('dash-activity') && !(agentState?.tool_executions?.length)) {
    const actions = overview.actions || [];
    get('dash-activity').replaceChildren(...(actions.length ? actions.slice(0, 6).map((a) => {
      const li = document.createElement('li');
      const row = el('div', null, 'feed-row');
      row.append(el('strong', `${a.action} · ${a.target}`), pill(a.ok ? 'ok' : 'failed', a.ok ? 'ok' : 'bad'));
      li.append(row, el('div', `${ago(a.ts)} · ${a.reason || ''}`, 'feed-meta'));
      return li;
    }) : [el('li', 'No enforcement or agent activity yet', 'empty-state muted')]));
  }

  renderEventsView(term);
  renderAlertsView(alerts);
  renderPoliciesView();
  renderTargetsView(term);
  renderSystemStatus();
}

function renderSystemStatus() {
  const ul = get('dash-system-status');
  if (!ul) return;
  const rows = [];
  if (overview) {
    rows.push(statusRow('Enforce Mode', overview.enforce ? 'Active (--enforce)' : 'Report-Only', overview.enforce ? 'ok' : 'warn'));
    rows.push(statusRow('AI Guard Preset', overview.strict_ai ? 'strict-ai' : 'standard', overview.strict_ai ? 'ok' : ''));
    rows.push(statusRow('Self-Check', overview.self_check?.ok === false ? 'Mismatch' : 'Verified', overview.self_check?.ok === false ? 'bad' : 'ok'));
  }
  if (agentState) {
    const llm = agentState.llm;
    const llmLabel = llm.provider === 'builtin' ? 'Built-in' : `${llm.provider}:${llm.model}`;
    const llmOk = llm.provider === 'builtin' || llm.provider === 'local' || llm.has_api_key;
    rows.push(statusRow('LLM Engine', llmLabel.length > 24 ? llmLabel.slice(0, 22) + '…' : llmLabel, llmOk ? 'ok' : 'warn'));
    rows.push(statusRow('Secret Masking', agentState.governance?.mask_secrets_for_llm ? 'Enforced' : 'Off', agentState.governance?.mask_secrets_for_llm ? 'ok' : 'bad'));
  }
  ul.replaceChildren(...rows);
}

function renderEventsView(term) {
  const banned = bannedSet();
  const webBody = get('web-attackers-body');
  if (webBody && overview) {
    const w = overview.web || {};
    if (get('web-log-path')) get('web-log-path').textContent = w.log || '';
    if (get('web-total-pill')) get('web-total-pill').textContent = w.ok ? String(w.total || 0) : 'error';
    if (!w.ok) {
      const tr = document.createElement('tr');
      const td = cell(`${t('cantRead')}: ${w.error || ''}`, 'empty-state muted');
      td.colSpan = 5;
      tr.append(td);
      webBody.replaceChildren(tr);
    } else {
      const list = (w.offenders || []).filter((o) =>
        scopeAllowsSource('web-watch', `${w.log || ''} ${o.ip || ''} ${o.reason || ''}`)
        && (!term || JSON.stringify(o).toLowerCase().includes(term)),
      );
      const jail = session?.jails?.[0] || 'redguard';
      webBody.replaceChildren(...(list.length ? list.map((o) => {
        const tr = document.createElement('tr');
        const clsTd = document.createElement('td');
        if (o.webshell) clsTd.append(badge('critical', t('shellAlert')), ' ');
        for (const [k, n] of Object.entries(o.kinds || {})) clsTd.append(el('span', `${k} ${n}`, 'kind'));
        if (o.burst >= 20) clsTd.append(el('span', `burst ${o.burst}/10s`, 'kind'));
        const sampTd = document.createElement('td');
        for (const s of (o.shells || []).concat(o.samples || [])) {
          sampTd.append(el('span', decoded(s), 'sample'));
        }
        tr.append(
          cell(o.ip, 'mono nowrap'),
          cell(numFmt.format(o.requests || 0), 'nowrap'),
          clsTd,
          sampTd,
          cell(banButton(o.ip, jail, 'web: ' + (o.reason || 'attack'), banned)),
        );
        return tr;
      }) : [(() => {
        const tr = document.createElement('tr');
        const td = cell('No web attackers found', 'empty-state muted');
        td.colSpan = 5;
        tr.append(td);
        return tr;
      })()]));
    }
  }

  const sshBody = get('ssh-attackers-body');
  if (sshBody && overview) {
    const s = overview.ssh || {};
    if (get('ssh-log-path')) get('ssh-log-path').textContent = s.log || '';
    if (get('ssh-total-pill')) get('ssh-total-pill').textContent = s.ok ? String(s.total || 0) : 'error';
    if (!s.ok) {
      const tr = document.createElement('tr');
      const td = cell(`${t('cantRead')}: ${s.error || ''}`, 'empty-state muted');
      td.colSpan = 4;
      tr.append(td);
      sshBody.replaceChildren(tr);
    } else {
      const list = (s.offenders || []).filter((o) =>
        scopeAllowsSource('ssh-watch', `${s.log || ''} ${o.ip || ''}`)
        && (!term || JSON.stringify(o).toLowerCase().includes(term)),
      );
      const jail = session?.jails?.includes('sshd') ? 'sshd' : (session?.jails?.[0] || 'sshd');
      sshBody.replaceChildren(...(list.length ? list.map((o) => {
        const tr = document.createElement('tr');
        tr.append(
          cell(o.ip, 'mono nowrap'),
          cell(numFmt.format(o.failures || 0), 'nowrap'),
          cell((o.users || []).join(', '), 'mono'),
          cell(banButton(o.ip, jail, `${o.failures} failed SSH logins`, banned)),
        );
        return tr;
      }) : [(() => {
        const tr = document.createElement('tr');
        const td = cell('No SSH brute-force attackers found', 'empty-state muted');
        td.colSpan = 4;
        tr.append(td);
        return tr;
      })()]));
    }
  }

  const auditBody = get('audit-actions-body');
  if (auditBody && overview) {
    const actions = (overview.actions || []).filter((a) => !term || JSON.stringify(a).toLowerCase().includes(term));
    auditBody.replaceChildren(...(actions.length ? actions.map((a) => {
      const tr = document.createElement('tr');
      tr.append(
        cell(ago(a.ts), 'nowrap'),
        cell(a.action),
        cell(a.target, 'mono nowrap'),
        cell(a.reason || ''),
        cell(pill(a.ok ? 'done' : 'failed', a.ok ? 'ok' : 'bad')),
        cell(el('code', a.undo || '')),
      );
      return tr;
    }) : [(() => {
      const tr = document.createElement('tr');
      const td = cell('No enforcement actions recorded', 'empty-state muted');
      td.colSpan = 6;
      tr.append(td);
      return tr;
    })()]));
  }
}

function renderAlertsView(alerts) {
  const body = get('alerts-body');
  if (!body) return;
  body.replaceChildren(...(alerts.length ? alerts.map((a) => {
    const tr = document.createElement('tr');
    const actCell = document.createElement('td');
    if (a.ip) {
      actCell.append(banButton(a.ip, a.jail, `${a.source}: ${a.detail}`, new Set(a.banned ? [a.ip] : [])));
    } else {
      const btn = el('button', 'Inspect', 'secondary small');
      btn.type = 'button';
      btn.addEventListener('click', () => setView(a.nav || 'targets'));
      actCell.append(btn);
    }
    tr.append(
      cell(badge(a.severity)),
      cell(a.source, 'mono nowrap'),
      cell(a.subject),
      cell(a.detail),
      actCell,
    );
    return tr;
  }) : [(() => {
    const tr = document.createElement('tr');
    const td = cell('No active alerts', 'empty-state muted');
    td.colSpan = 5;
    tr.append(td);
    return tr;
  })()]));
}

function renderPoliciesView() {
  if (guardCfg && !policyFormHydrated) {
    if (get('cfg-strict-ai')) get('cfg-strict-ai').checked = Boolean(guardCfg.strict_ai);
    if (get('cfg-honey-prompts')) get('cfg-honey-prompts').checked = Boolean(guardCfg.honey_prompts);
    if (get('cfg-enforce')) get('cfg-enforce').checked = Boolean(guardCfg.enforce);
    if (get('cfg-honeypots')) get('cfg-honeypots').value = (guardCfg.honeypot_paths || []).join(', ');
    if (get('config-path-note') && guardCfg.config_path) {
      get('config-path-note').textContent = `Persists to ${guardCfg.config_path}`;
    }
    const ro = !guardCfg.writable;
    for (const id of ['cfg-strict-ai', 'cfg-honey-prompts', 'cfg-enforce', 'cfg-honeypots', 'cfg-save-btn']) {
      if (get(id)) get(id).disabled = ro;
    }
    policyFormHydrated = true;
  }

  const jailSel = get('ban-jail');
  if (jailSel && session?.jails && jailSel.options.length === 0) {
    for (const j of session.jails) jailSel.append(el('option', j));
  }
  if (get('ban-submit-btn')) get('ban-submit-btn').disabled = !canAct();
  if (get('allowlist-summary') && overview) {
    const extra = (overview.allow || []).join(', ');
    get('allowlist-summary').textContent = 'Protected: loopback, your own IP, SSH session' + (extra ? `, ${extra}` : '');
  }

  const box = get('jails-container');
  if (box && overview) {
    const jails = overview.jails || [];
    const totalBans = jails.reduce((n, j) => n + (j.bans ? j.bans.length : 0), 0);
    if (get('jails-total-pill')) get('jails-total-pill').textContent = String(totalBans);
    box.replaceChildren(...jails.map((j) => {
      const wrap = el('div', null, 'jail-block');
      const head = el('div', null, 'jail-head');
      head.append(el('strong', `Jail: ${j.jail}`, 'mono'), pill(j.ok ? `${(j.bans || []).length} banned` : 'error', j.ok ? ((j.bans || []).length ? 'warn' : 'ok') : 'bad'));
      wrap.append(head);
      if (!j.ok) {
        wrap.append(el('p', j.error || 'Cannot read jail', 'muted'));
      } else if (!(j.bans || []).length) {
        wrap.append(el('p', t('noBans'), 'muted'));
      } else {
        const tbl = document.createElement('table');
        tbl.className = 'data-table';
        const thead = document.createElement('thead');
        const htr = document.createElement('tr');
        for (const h of ['IP', 'REASON', 'BANNED', 'ACTION']) htr.append(el('th', h));
        thead.append(htr);
        const tbody = document.createElement('tbody');
        for (const b of j.bans) {
          const tr = document.createElement('tr');
          const actBtn = canAct()
            ? (() => {
                const btn = el('button', t('unban'), 'secondary small');
                btn.type = 'button';
                btn.addEventListener('click', () => banAction('unban', b.ip, j.jail));
                return btn;
              })()
            : el('span', 'read-only', 'muted');
          tr.append(
            cell(b.ip, 'mono nowrap'),
            cell(b.reason || t('notByRedguard')),
            cell(ago(b.since), 'nowrap'),
            cell(actBtn),
          );
          tbody.append(tr);
        }
        tbl.append(thead, tbody);
        wrap.append(el('div', null, 'table-wrap'));
        wrap.lastChild.append(tbl);
      }
      return wrap;
    }));
  }
}

function renderTargetsView(term) {
  if (!overview) return;
  const d = overview.doctor || { checks: [] };
  if (get('doctor-checked-at')) get('doctor-checked-at').textContent = 'Checked ' + ago(d.time);
  if (get('doctor-summary-pills')) {
    get('doctor-summary-pills').replaceChildren(
      badge('critical', `HIGH ${d.high || 0}`), ' ',
      badge('warn', `WARN ${d.warn || 0}`), ' ',
      badge('skip', `SKIP ${d.skipped || 0}`),
    );
  }
  const list = get('doctor-checks-list');
  if (list) {
    const order = { high: 0, warn: 1, skip: 2, ok: 3 };
    const checks = (d.checks || [])
      .filter((c) => !term || (c.area + ' ' + c.message + ' ' + (c.fix || '')).toLowerCase().includes(term))
      .slice()
      .sort((a, b) => (order[a.level] ?? 9) - (order[b.level] ?? 9));
    list.replaceChildren(...checks.map((c) => {
      const li = document.createElement('li');
      const msgDiv = document.createElement('div');
      msgDiv.append(el('div', c.message));
      if (c.fix) msgDiv.append(el('div', 'Fix: ' + c.fix, 'feed-meta'));
      li.append(badge(c.level), el('span', c.area, 'mono muted'), msgDiv);
      return li;
    }));
  }

  const fimBox = get('fim-body');
  if (fimBox) {
    const f = overview.fim;
    if (!f) {
      if (get('fim-subtitle')) get('fim-subtitle').textContent = 'Not configured';
      fimBox.replaceChildren(el('p', 'Pass --fim-baseline or configure [fim].baseline in redguard.toml', 'muted'));
    } else if (!f.ok) {
      if (get('fim-subtitle')) get('fim-subtitle').textContent = f.baseline;
      fimBox.replaceChildren(el('p', f.error || 'Error reading FIM baseline', 'muted'));
    } else {
      if (get('fim-subtitle')) get('fim-subtitle').textContent = `${f.baseline} · ${f.recorded} file(s)`;
      const c = f.changes || {};
      const rows = [
        ...(c.modified || []).map((p) => ['high', 'MODIFIED', p]),
        ...(c.added || []).map((p) => ['high', 'ADDED', p]),
        ...(c.removed || []).map((p) => ['warn', 'REMOVED', p]),
      ];
      if (!rows.length) {
        fimBox.replaceChildren(pill(`Clean (${f.recorded} files verified)`, 'ok'));
      } else {
        const ul = el('ul', null, 'feed-list');
        for (const [lv, st, p] of rows) {
          const li = document.createElement('li');
          li.append(badge(lv, st), ' ', el('span', p, 'mono'));
          ul.append(li);
        }
        fimBox.replaceChildren(ul);
      }
    }
  }

  const wsBox = get('webshell-body');
  if (wsBox) {
    const w = overview.webshell;
    if (!w) {
      if (get('webshell-subtitle')) get('webshell-subtitle').textContent = 'Not configured';
      wsBox.replaceChildren(el('p', 'Pass --web-root or configure [web].web_root in redguard.toml', 'muted'));
    } else {
      if (get('webshell-subtitle')) get('webshell-subtitle').textContent = (w.roots || []).join(', ');
      const items = w.findings || [];
      if (!items.length) {
        wsBox.replaceChildren(pill('Clean (no web shells found)', 'ok'));
      } else {
        const ul = el('ul', null, 'feed-list');
        for (const item of items) {
          const li = document.createElement('li');
          li.append(badge('critical', 'SHELL'), ' ', el('span', item.path, 'mono'), el('div', (item.reasons || []).join(', '), 'feed-meta'));
          ul.append(li);
        }
        wsBox.replaceChildren(ul);
      }
    }
  }

  const scBox = get('selfcheck-body');
  if (scBox) {
    const sc = overview.self_check;
    if (!sc || sc.error) {
      scBox.replaceChildren(el('p', sc?.error || 'Unavailable', 'muted'));
    } else {
      const exe = sc.exe || {};
      const ul = el('ul', null, 'status-list');
      ul.append(
        statusRow('Executable', exe.path || '-', exe.ok ? 'ok' : 'bad'),
        statusRow('Binary SHA-256', exe.sha256 ? exe.sha256.slice(0, 24) + '…' : '-', 'ok'),
        statusRow('Permissions Safe', exe.ok ? 'Yes (no group/world write)' : 'Unsafe write bits!', exe.ok ? 'ok' : 'bad'),
      );
      for (const c of sc.configs || []) {
        ul.append(statusRow('Config: ' + c.path, c.ok ? 'ok' : 'unsafe perms', c.ok ? 'ok' : 'bad'));
      }
      scBox.replaceChildren(ul);
    }
  }
}

// ---- Multi-Agent AI Workspace ---------------------------------------------

function appendInlineMarkdown(parent, line) {
  const tokens = line.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  for (const tok of tokens) {
    if (!tok) continue;
    if (tok.startsWith('**') && tok.endsWith('**') && tok.length > 4) {
      parent.append(el('strong', tok.slice(2, -2)));
    } else if (tok.startsWith('`') && tok.endsWith('`') && tok.length > 2) {
      parent.append(el('code', tok.slice(1, -1)));
    } else {
      parent.append(document.createTextNode(tok));
    }
  }
}

function renderMarkdownDom(markdown) {
  const wrap = el('div', null, 'msg-body');
  let ul = null;
  const flushUl = () => {
    if (ul) { wrap.append(ul); ul = null; }
  };
  for (const rawLine of String(markdown || '').split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) { flushUl(); continue; }
    if (trimmed.startsWith('#### ')) {
      flushUl();
      const h = el('h4', '');
      appendInlineMarkdown(h, trimmed.slice(5));
      wrap.append(h);
    } else if (trimmed.startsWith('### ')) {
      flushUl();
      const h = el('h3', '');
      appendInlineMarkdown(h, trimmed.slice(4));
      wrap.append(h);
    } else if (trimmed.startsWith('> ')) {
      flushUl();
      const bq = document.createElement('blockquote');
      appendInlineMarkdown(bq, trimmed.slice(2));
      wrap.append(bq);
    } else if (trimmed.startsWith('- ') || trimmed.startsWith('* ')) {
      if (!ul) ul = document.createElement('ul');
      const li = document.createElement('li');
      appendInlineMarkdown(li, trimmed.slice(2));
      ul.append(li);
    } else {
      flushUl();
      const p = document.createElement('p');
      appendInlineMarkdown(p, trimmed);
      wrap.append(p);
    }
  }
  flushUl();
  return wrap;
}

function renderAgentState(st) {
  agentState = st;
  const tasks = st.tasks || [];
  const runningTasks = tasks.filter((x) => x.status === 'running' || x.status === 'awaiting_approval');
  const pendingApprovals = (st.approvals || []).filter((a) => a.status === 'pending');

  if (get('nav-tasks-count')) get('nav-tasks-count').textContent = numFmt.format(tasks.length);
  if (get('nav-tools-count')) get('nav-tools-count').textContent = numFmt.format((st.tool_executions || []).length);
  if (get('nav-llm-count')) get('nav-llm-count').textContent = numFmt.format((st.llm_recordings || []).length);
  if (get('nav-approvals-count')) get('nav-approvals-count').textContent = numFmt.format(pendingApprovals.length);
  if (get('nav-chat-pill')) get('nav-chat-pill').hidden = runningTasks.length === 0;
  if (get('footer-llm-label')) {
    get('footer-llm-label').textContent = st.llm.provider === 'builtin'
      ? 'Built-in Planner'
      : `${st.llm.provider} · ${st.llm.model}`;
  }

  if (get('kpi-tasks')) {
    get('kpi-tasks').textContent = `${runningTasks.length} / ${tasks.length}`;
    get('kpi-tasks-sub').textContent = runningTasks.length
      ? `Running: @${runningTasks[0].active_agent} (${runningTasks[0].step}/${runningTasks[0].max_steps})`
      : (pendingApprovals.length ? `${pendingApprovals.length} pending approval(s)` : (tasks.length ? `Last: ${tasks[0].status}` : 'No tasks yet'));
  }
  if (get('kpi-tokens')) {
    const tu = st.llm.token_usage || {};
    get('kpi-tokens').textContent = numFmt.format(tu.total || 0);
    get('kpi-tokens-sub').textContent = `In ${numFmt.format(tu.input || 0)} · Out ${numFmt.format(tu.output || 0)} (${tu.calls || 0} calls)`;
  }

  if (get('live-indicator')) {
    if (runningTasks.length > 0) {
      get('live-indicator').classList.add('scanning');
      get('live-indicator-text').textContent = `Agent @${runningTasks[0].active_agent} active…`;
      if (get('sys-mode-dot')) get('sys-mode-dot').className = 'status-dot busy';
    } else if (pendingApprovals.length > 0) {
      get('live-indicator').classList.remove('scanning');
      get('live-indicator-text').textContent = `${pendingApprovals.length} approval pending`;
      if (get('sys-mode-dot')) get('sys-mode-dot').className = 'status-dot busy';
    } else {
      get('live-indicator').classList.remove('scanning');
      get('live-indicator-text').textContent = t('ready');
      if (get('sys-mode-dot')) get('sys-mode-dot').className = 'status-dot ok';
    }
  }

  // Dashboard Tasks table
  const dtBody = get('dash-tasks-body');
  if (dtBody) {
    if (tasks.length) {
      dtBody.replaceChildren(...tasks.slice(0, 8).map((tk) => {
        const tr = document.createElement('tr');
        const btn = el('button', tk.goal.length > 65 ? tk.goal.slice(0, 62) + '…' : tk.goal, 'text-button');
        btn.type = 'button';
        btn.addEventListener('click', () => { activeThreadId = tk.thread_id; lastMsgSignature = ''; renderChat(st); setView('chat'); });
        const stCls = tk.status === 'completed' ? 'ok' : tk.status === 'failed' ? 'bad' : 'warn';
        const actTd = document.createElement('td');
        const chatBtn = el('button', 'Chat', 'secondary small');
        chatBtn.type = 'button';
        chatBtn.addEventListener('click', () => { activeThreadId = tk.thread_id; lastMsgSignature = ''; renderChat(st); setView('chat'); });
        actTd.append(chatBtn);
        if (tk.status === 'running' || tk.status === 'awaiting_approval') {
          const stopBtn = el('button', 'Stop', 'secondary small');
          stopBtn.type = 'button';
          stopBtn.addEventListener('click', () => cancelAgentTask(tk.id));
          actTd.append(' ', stopBtn);
        }
        tr.append(
          cell(btn),
          cell(pill(tk.status, stCls)),
          cell(tk.engine),
          cell(`step ${tk.step}/${tk.max_steps} (@${tk.active_agent})`),
          cell(`${tk.tool_calls} tools · ${tk.findings_count} signals`),
          actTd,
        );
        return tr;
      }));
    } else if (overview && (overview.actions || []).length) {
      dtBody.replaceChildren(...overview.actions.slice(0, 5).map((a) => {
        const tr = document.createElement('tr');
        tr.append(
          cell(`${a.action}: ${a.target}`),
          cell(pill(a.ok ? 'done' : 'failed', a.ok ? 'ok' : 'bad')),
          cell('enforce'),
          cell('completed'),
          cell(a.reason || ''),
          cell(el('code', a.undo || '')),
        );
        return tr;
      }));
    } else {
      const tr = document.createElement('tr');
      const td = cell('No tasks yet — start an investigation in Chat or Tasks', 'empty-state muted');
      td.colSpan = 6;
      tr.append(td);
      dtBody.replaceChildren(tr);
    }
  }

  // Activity feed prefers recent tool executions when present
  if ((st.tool_executions || []).length > 0 && get('dash-activity')) {
    get('dash-activity').replaceChildren(...st.tool_executions.slice(0, 8).map((ex) => {
      const li = document.createElement('li');
      const row = el('div', null, 'feed-row');
      row.append(
        el('strong', `@${ex.agent} → ${ex.tool}`),
        pill(`${ex.status} · ${ex.duration_ms}ms`, ex.status === 'ok' ? 'ok' : 'bad'),
      );
      li.append(row, el('div', `${shortTime(ex.created_at)} · ${ex.output_preview.slice(0, 110)}`, 'feed-meta'));
      return li;
    }));
  }

  renderSystemStatus();
  renderChat(st);
  renderSchedulesList(st);
  renderTasksTable(st);
  renderEvidence(st);
  renderApprovals(st);
  renderSkillsAndTools(st);
  renderMcpTable(st);
  const isAuto = Boolean(st.governance?.autonomous_mode);
  const autoChip = get('autonomy-chip');
  if (autoChip) {
    autoChip.className = 'live-chip ' + (isAuto ? 'autonomy-on' : 'autonomy-off');
  }
  if (get('autonomy-chip-text')) {
    get('autonomy-chip-text').textContent = isAuto ? 'Autonomous' : 'Supervised';
  }
  if (get('footer-llm-label')) {
    get('footer-llm-label').textContent = `${isAuto ? 'Autonomous' : 'Supervised'} · ${st.llm?.model || 'builtin'}`;
  }
  if (get('brand-mode-badge') && !overview?.read_only) {
    get('brand-mode-badge').textContent = isAuto ? 'AUTO' : 'GUARD';
  }
  if (!agentFormHydrated) {
    hydrateAgentForms(st);
    agentFormHydrated = true;
  }
}

function syncGovCheckboxes() {
  const autoOn = Boolean(get('gov-autonomous')?.checked);
  for (const id of ['gov-ban', 'gov-cfg', 'gov-notify']) {
    const box = get(id);
    if (box) box.disabled = autoOn;
  }
}

function hydrateAgentForms(st) {
  if (get('llm-provider')) {
    get('llm-provider').value = st.llm.provider;
    get('llm-endpoint').value = st.llm.endpoint || '';
    get('llm-model').value = st.llm.model || '';
    get('llm-temp').value = String(st.llm.temperature ?? 0.2);
    get('llm-max-tokens').value = String(st.llm.max_tokens ?? 1800);
    if (st.llm.has_api_key) {
      get('llm-apikey').placeholder = `Configured (${st.llm.api_key_preview}) — leave blank to keep`;
    }
  }
  if (get('gov-ban')) {
    if (get('gov-autonomous')) get('gov-autonomous').checked = Boolean(st.governance.autonomous_mode);
    get('gov-ban').checked = Boolean(st.governance.require_approval_ban);
    get('gov-cfg').checked = Boolean(st.governance.require_approval_config);
    if (get('gov-notify')) get('gov-notify').checked = Boolean(st.governance.require_approval_notify);
    get('gov-mask').checked = Boolean(st.governance.mask_secrets_for_llm);
    get('gov-max-steps').value = String(st.governance.max_steps_per_task || 12);
    syncGovCheckboxes();
  }
  renderAgentCards(st);
}

function renderChat(st) {
  const threads = st.threads || [];
  if (!activeThreadId || !threads.some((th) => th.id === activeThreadId)) {
    activeThreadId = threads[0]?.id || null;
  }
  const ul = get('chat-threads');
  if (ul) {
    ul.replaceChildren(...threads.map((th) => {
      const li = document.createElement('li');
      const btn = el('button', null, 'thread-btn' + (th.id === activeThreadId ? ' active' : ''));
      btn.type = 'button';
      btn.append(document.createTextNode(th.title), el('small', `${th.messages.length} msgs · ${shortTime(th.updated_at)}`));
      btn.addEventListener('click', () => {
        activeThreadId = th.id;
        lastMsgSignature = '';
        renderChat(agentState);
      });
      li.append(btn);
      return li;
    }));
  }

  const activeThread = threads.find((th) => th.id === activeThreadId);
  const box = get('chat-messages');
  if (!box || !activeThread) return;
  const sig = `${activeThread.id}:${activeThread.messages.length}:${(st.approvals || []).map((a) => `${a.id}:${a.status}`).join(',')}`;
  if (sig === lastMsgSignature) return;
  lastMsgSignature = sig;

  box.replaceChildren(...activeThread.messages.map((m) => {
    const cls = m.role === 'user' ? 'user' : (m.kind || 'text');
    const card = el('article', null, `chat-msg ${cls}`);
    const meta = el('div', null, 'msg-meta');
    if (m.role === 'user') meta.append(el('span', 'You'));
    else meta.append(el('span', '@' + (m.agent || 'coordinator'), 'agent-tag'));
    meta.append(el('span', shortTime(m.created_at)));
    card.append(meta, renderMarkdownDom(m.content));

    if (m.kind === 'tool' && m.meta) {
      const det = document.createElement('details');
      det.append(el('summary', `Tool details: ${m.meta.tool || ''}`));
      det.append(el('pre', JSON.stringify(m.meta.output ?? m.meta.error ?? m.meta, null, 2), 'tool-output-pre'));
      card.append(det);
    }
    if (m.kind === 'approval' && m.meta?.approval_id) {
      const apr = (st.approvals || []).find((a) => a.id === m.meta.approval_id);
      const row = el('div', null, 'form-actions');
      if (apr && apr.status === 'pending') {
        const yes = el('button', 'Approve', 'small');
        yes.type = 'button';
        yes.addEventListener('click', () => decideApproval(apr.id, 'approved'));
        const no = el('button', 'Deny', 'secondary small');
        no.type = 'button';
        no.addEventListener('click', () => decideApproval(apr.id, 'denied'));
        row.append(yes, no);
      } else if (apr) {
        row.append(pill(`Decision: ${apr.status}`, apr.status === 'approved' ? 'ok' : 'bad'));
      }
      card.append(row);
    }
    return card;
  }));
  box.scrollTop = box.scrollHeight;
}

function renderTasksTable(st) {
  const body = get('tasks-table-body');
  if (!body) return;
  const tasks = st.tasks || [];
  if (!tasks.length) {
    const tr = document.createElement('tr');
    const td = cell('No autonomous tasks yet', 'empty-state muted');
    td.colSpan = 8;
    tr.append(td);
    body.replaceChildren(tr);
    return;
  }
  body.replaceChildren(...tasks.map((tk) => {
    const tr = document.createElement('tr');
    const stCls = tk.status === 'completed' ? 'ok' : tk.status === 'failed' ? 'bad' : 'warn';
    const actTd = document.createElement('td');
    const open = el('button', 'Chat', 'secondary small');
    open.type = 'button';
    open.addEventListener('click', () => { activeThreadId = tk.thread_id; lastMsgSignature = ''; renderChat(agentState); setView('chat'); });
    actTd.append(open);
    if (tk.status === 'running' || tk.status === 'awaiting_approval') {
      const stop = el('button', 'Cancel', 'secondary small');
      stop.type = 'button';
      stop.addEventListener('click', () => cancelAgentTask(tk.id));
      actTd.append(' ', stop);
    }
    tr.append(
      cell(tk.id, 'mono'),
      cell(tk.goal),
      cell(pill(tk.status, stCls)),
      cell('@' + tk.active_agent),
      cell(`${tk.step} / ${tk.max_steps}`),
      cell(String(tk.tool_calls)),
      cell(tk.engine),
      actTd,
    );
    return tr;
  }));
}

function renderEvidence(st) {
  const tBody = get('tool-exec-body');
  if (tBody) {
    const rows = st.tool_executions || [];
    tBody.replaceChildren(...(rows.length ? rows.map((ex) => {
      const tr = document.createElement('tr');
      const detailTd = document.createElement('td');
      detailTd.append(el('code', JSON.stringify(ex.args || {})), el('div', ex.output_preview.slice(0, 220), 'feed-meta'));
      tr.append(
        cell(shortTime(ex.created_at), 'nowrap'),
        cell('@' + ex.agent),
        cell(ex.tool, 'mono'),
        cell(pill(ex.status, ex.status === 'ok' ? 'ok' : 'bad')),
        cell(`${ex.duration_ms}ms`, 'nowrap'),
        detailTd,
      );
      return tr;
    }) : [(() => {
      const tr = document.createElement('tr');
      const td = cell('No tool executions recorded yet', 'empty-state muted');
      td.colSpan = 6;
      tr.append(td);
      return tr;
    })()]));
  }

  const lBody = get('llm-rec-body');
  if (lBody) {
    const rows = st.llm_recordings || [];
    lBody.replaceChildren(...(rows.length ? rows.map((rec) => {
      const tr = document.createElement('tr');
      tr.append(
        cell(shortTime(rec.created_at), 'nowrap'),
        cell('@' + rec.agent),
        cell(`${rec.provider}:${rec.model}`),
        cell(`${rec.input_tokens} / ${rec.output_tokens}`, 'nowrap'),
        cell(`${rec.duration_ms}ms`, 'nowrap'),
        cell(pill(rec.status, rec.status === 'ok' ? 'ok' : 'warn')),
        cell(rec.response_preview.slice(0, 200)),
      );
      return tr;
    }) : [(() => {
      const tr = document.createElement('tr');
      const td = cell('No LLM calls recorded yet', 'empty-state muted');
      td.colSpan = 7;
      tr.append(td);
      return tr;
    })()]));
  }
}

function renderApprovals(st) {
  const body = get('approvals-body');
  if (!body) return;
  const items = st.approvals || [];
  body.replaceChildren(...(items.length ? items.map((a) => {
    const tr = document.createElement('tr');
    const cls = a.status === 'approved' ? 'ok' : a.status === 'denied' ? 'bad' : 'warn';
    const actTd = document.createElement('td');
    if (a.status === 'pending') {
      const yes = el('button', 'Approve', 'small');
      yes.type = 'button';
      yes.addEventListener('click', () => decideApproval(a.id, 'approved'));
      const no = el('button', 'Deny', 'secondary small');
      no.type = 'button';
      no.addEventListener('click', () => decideApproval(a.id, 'denied'));
      actTd.append(yes, ' ', no);
    } else {
      actTd.textContent = shortTime(a.decided_at);
    }
    tr.append(cell(a.id, 'mono'), cell('@' + a.agent), cell(a.action, 'mono'), cell(a.detail), cell(pill(a.status, cls)), actTd);
    return tr;
  }) : [(() => {
    const tr = document.createElement('tr');
    const td = cell('No approval requests yet', 'empty-state muted');
    td.colSpan = 6;
    tr.append(td);
    return tr;
  })()]));
}

function renderAgentCards(st) {
  const grid = get('agents-grid');
  if (!grid) return;
  grid.replaceChildren(...(st.agents || []).map((ag) => {
    const card = el('article', null, 'card');
    const head = el('div', null, 'agent-card-head');
    const titleWrap = document.createElement('div');
    titleWrap.append(el('h2', `${ag.name} (@${ag.id})`), el('div', ag.role, 'feed-meta'));
    const toggleLabel = el('label', null, 'inline-label');
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.checked = ag.enabled;
    toggleLabel.append(cb, ' Enabled');
    head.append(titleWrap, toggleLabel);
    const pills = el('div', null, 'tool-pills');
    for (const tn of ag.tools || []) pills.append(pill(tn));
    const ta = document.createElement('textarea');
    ta.rows = 3;
    ta.value = ag.system_prompt;
    const save = el('button', 'Save Agent', 'secondary small');
    save.type = 'button';
    const status = el('span', '', 'muted');
    save.addEventListener('click', async () => {
      try {
        await api('/api/agent/agents', { id: ag.id, enabled: cb.checked, system_prompt: ta.value });
        status.textContent = ' Saved';
        await refreshAgentState();
      } catch (err) {
        status.textContent = ' ' + err.message;
      }
    });
    const actions = el('div', null, 'form-actions mt-gap');
    actions.append(save, status);
    card.append(head, el('p', ag.description, 'muted'), pills, ta, actions);
    return card;
  }));
}

function renderSkillsAndTools(st) {
  const skills = st.skills || [];
  const skey = skills.map((s) => `${s.id}:${s.name}:${s.default_agent}`).join('|');
  if (skey !== renderedSkillsKey) {
    renderedSkillsKey = skey;
    for (const selId of ['chat-skill', 'task-skill']) {
      const sel = get(selId);
      if (!sel) continue;
      const first = sel.options[0];
      sel.replaceChildren(...(first ? [first] : []));
      for (const s of skills) {
        const o = el('option', `/${s.id} — ${s.name}`);
        o.value = s.id;
        sel.append(o);
      }
    }
    const chips = get('chat-skill-chips');
    if (chips) {
      chips.replaceChildren(...skills.slice(0, 6).map((s) => {
        const b = el('button', '/' + s.id, 'chip-btn');
        b.type = 'button';
        b.title = s.description;
        b.addEventListener('click', () => runSkillInChat(s));
        return b;
      }));
    }
    const grid = get('skills-grid');
    if (grid) {
      grid.replaceChildren(...skills.map((s) => {
        const card = el('article', null, 'card');
        const head = el('div', null, 'agent-card-head');
        const tw = document.createElement('div');
        tw.append(el('h3', s.name), el('div', `/${s.id} · @${s.default_agent} · ${s.source}`, 'feed-meta'));
        const runBtn = el('button', 'Run Skill', 'small');
        runBtn.type = 'button';
        runBtn.addEventListener('click', () => runSkillInChat(s));
        head.append(tw, runBtn);
        card.append(head, el('p', s.description, 'muted'));
        return card;
      }));
    }
  }

  const tools = st.tools || [];
  const tSel = get('tool-play-select');
  if (tSel && tSel.options.length === 0) {
    for (const tl of tools) {
      const o = el('option', `${tl.name} — ${tl.description}`);
      o.value = tl.name;
      o.dataset.hint = tl.schema_hint;
      tSel.append(o);
    }
    if (tools[0] && get('tool-play-args')) get('tool-play-args').value = tools[0].schema_hint;
    tSel.addEventListener('change', () => {
      const opt = tSel.selectedOptions[0];
      if (opt?.dataset.hint && get('tool-play-args')) get('tool-play-args').value = opt.dataset.hint;
    });
  }
  const tGrid = get('tools-grid');
  if (tGrid && tGrid.children.length === 0) {
    tGrid.replaceChildren(...tools.map((tl) => {
      const card = el('article', null, 'card');
      const head = el('div', null, 'agent-card-head');
      head.append(el('h3', tl.name), pill(tl.category + (tl.requires_approval ? ' · approval' : ''), tl.requires_approval ? 'warn' : ''));
      const hintWrap = el('div', null, 'mt-gap');
      hintWrap.append(el('code', tl.schema_hint));
      card.append(head, el('p', tl.description, 'muted'), hintWrap);
      return card;
    }));
  }
}

let renderedMcpToolsKey = '';
function setMcpActionStatus(text, isError) {
  const node = get('mcp-action-status');
  if (!node) return;
  node.dataset.error = isError ? 'true' : 'false';
  node.textContent = text;
}

function renderMcpTable(st) {
  const body = get('mcp-body');
  if (!body) return;
  const servers = st.mcp_servers || [];
  body.replaceChildren(...servers.map((m) => {
    const tr = document.createElement('tr');
    const targetTd = cell(m.target, 'mono');
    if (m.last_error) {
      const errDiv = document.createElement('div');
      errDiv.className = 'muted';
      errDiv.dataset.error = 'true';
      errDiv.textContent = m.last_error;
      targetTd.append(errDiv);
    }
    const actTd = document.createElement('td');
    actTd.className = 'nowrap';
    if (m.id !== 'redguard-native') {
      const connBtn = el('button', 'Connect / Sync', 'secondary small');
      connBtn.type = 'button';
      connBtn.addEventListener('click', async () => {
        setMcpActionStatus(`Connecting ${m.name}…`, false);
        try {
          const res = await api('/api/agent/mcp/connect', { id: m.id });
          setMcpActionStatus(`Connected ${res.name} (${res.tools_count} tools)`, false);
          await refreshAgentState();
        } catch (err) {
          setMcpActionStatus(`Connect failed (${m.id}): ${err.message}`, true);
          await refreshAgentState();
        }
      });
      const delBtn = el('button', 'Delete', 'link-btn');
      delBtn.type = 'button';
      delBtn.addEventListener('click', async () => {
        try {
          await api('/api/agent/mcp/delete', { id: m.id });
          setMcpActionStatus(`Removed MCP ${m.id}`, false);
          await refreshAgentState();
        } catch (err) {
          setMcpActionStatus(err.message, true);
        }
      });
      actTd.append(connBtn, document.createTextNode(' '), delBtn);
    } else {
      actTd.append(el('span', 'Built-in', 'muted'));
    }

    tr.append(
      cell(m.id, 'mono'),
      cell(m.name),
      cell(m.transport),
      targetTd,
      cell(String(m.tools_count)),
      cell(pill(m.status, m.status === 'connected' ? 'ok' : (m.status === 'error' ? 'bad' : 'warn'))),
      actTd,
    );
    return tr;
  }));

  const extTools = [];
  for (const s of servers) {
    if (!s.enabled || s.id === 'redguard-native') continue;
    for (const tl of s.tools || []) {
      extTools.push({ serverId: s.id, serverName: s.name, tool: tl });
    }
  }
  const mKey = extTools.map((x) => `${x.serverId}/${x.tool.name}`).join('|');
  const sel = get('mcp-call-select');
  if (sel && mKey !== renderedMcpToolsKey) {
    renderedMcpToolsKey = mKey;
    const prev = sel.value;
    sel.replaceChildren();
    if (extTools.length === 0) {
      const o = el('option', '— No external MCP tools discovered yet (click Connect / Sync) —');
      o.value = '';
      sel.append(o);
      if (get('mcp-call-btn')) get('mcp-call-btn').disabled = true;
    } else {
      if (get('mcp-call-btn')) get('mcp-call-btn').disabled = false;
      for (const item of extTools) {
        const val = `${item.serverId}/${item.tool.name}`;
        const o = el('option', `${val} — ${item.tool.description || item.serverName}`);
        o.value = val;
        o.dataset.schema = JSON.stringify(item.tool.input_schema || {});
        sel.append(o);
      }
      if (prev && [...sel.options].some((o) => o.value === prev)) sel.value = prev;
    }
  }
}

async function runSkillInChat(skill) {
  setView('chat');
  try {
    const res = await api('/api/agent/chat/send', {
      thread_id: activeThreadId,
      message: '/' + skill.id,
      skill: skill.id,
      agent: skill.default_agent,
    });
    activeThreadId = res.thread_id;
    lastMsgSignature = '';
    await refreshAgentState();
  } catch (err) {
    if (get('chat-error')) {
      get('chat-error').dataset.error = 'true';
      get('chat-error').textContent = err.message;
    }
  }
}

async function decideApproval(id, decision) {
  try {
    await api('/api/agent/approvals', { id, decision });
    lastMsgSignature = '';
    await refreshAgentState();
    await loadOverview(false);
  } catch (err) {
    toast(err.message, true);
  }
}

async function cancelAgentTask(id) {
  try {
    await api('/api/agent/tasks/cancel', { id });
    await refreshAgentState();
  } catch { /* ignore */ }
}

async function loadOverview(refresh) {
  try {
    const [ov, cfg] = await Promise.all([
      api('/api/overview' + (refresh ? '?refresh=1' : '')),
      api('/api/config'),
    ]);
    overview = ov;
    guardCfg = cfg;
    if (refresh) policyFormHydrated = false;
    renderOverview();
  } catch (e) {
    if (e.message !== 'session') toast(e.message, true);
  }
}

async function refreshAgentState() {
  try {
    const st = await api('/api/agent/state');
    renderAgentState(st);
    const hasRunning = (st.tasks || []).some((tk) => tk.status === 'running' || tk.status === 'awaiting_approval');
    clearTimeout(agentPollTimer);
    agentPollTimer = setTimeout(refreshAgentState, hasRunning ? 1000 : 5000);
  } catch {
    clearTimeout(agentPollTimer);
    agentPollTimer = setTimeout(refreshAgentState, 5000);
  }
}

function wireEvents() {
  document.addEventListener('click', (e) => {
    const nav = e.target.closest('[data-nav]');
    if (nav) {
      e.preventDefault();
      setView(nav.dataset.nav);
    }
  });

  get('sidebar-toggle')?.addEventListener('click', () => {
    document.querySelector('.app-shell')?.classList.toggle('collapsed');
  });

  // Scope switcher popover (APEX CompanySwitcher style)
  const scopeBtn = get('scope-switcher-btn');
  const scopePop = get('scope-popover');
  if (scopeBtn && scopePop) {
    const closeScope = () => {
      scopePop.hidden = true;
      scopeBtn.setAttribute('aria-expanded', 'false');
    };
    scopeBtn.addEventListener('click', () => {
      const willOpen = scopePop.hidden;
      scopePop.hidden = !willOpen;
      scopeBtn.setAttribute('aria-expanded', String(willOpen));
    });
    get('scope-popover-list')?.addEventListener('click', (e) => {
      const opt = e.target.closest('[data-scope-val]');
      if (!opt) return;
      const val = opt.dataset.scopeVal || 'all';
      const sel = get('scope-filter');
      if (sel) {
        sel.value = val;
        sel.dispatchEvent(new Event('change'));
      }
      closeScope();
    });
    document.addEventListener('pointerdown', (e) => {
      if (!scopePop.hidden && !scopePop.contains(e.target) && !scopeBtn.contains(e.target)) closeScope();
    });
  }

  // APEX-style Command Search Dialog (⌘J / Ctrl+K / /)
  const cmdDialog = get('cmd-dialog');
  const cmdInput = get('global-search');
  const cmdResults = get('cmd-results');
  const renderCmdResults = () => {
    if (!cmdResults) return;
    const q = (cmdInput?.value || '').trim().toLowerCase();
    const out = [];
    for (const grp of document.querySelectorAll('.nav-group[data-group]')) {
      const gTitle = grp.querySelector('.nav-label span')?.textContent || 'Navigation';
      const matches = [];
      for (const navBtn of grp.querySelectorAll('.nav-item[data-nav]')) {
        const label = navBtn.querySelector('span:not(.nav-count):not(.nav-pill)')?.textContent?.trim() || '';
        const target = navBtn.dataset.nav;
        if (!q || label.toLowerCase().includes(q) || gTitle.toLowerCase().includes(q) || target.includes(q)) {
          matches.push({ target, label, gTitle });
        }
      }
      if (matches.length > 0) {
        out.push(el('div', gTitle, 'cmd-group-label'));
        for (const m of matches) {
          const item = document.createElement('button');
          item.type = 'button';
          item.className = 'cmd-item';
          item.dataset.cmdNav = m.target;
          item.append(el('span', m.label), el('small', m.gTitle));
          out.push(item);
        }
      }
    }
    if (q) {
      out.push(el('div', 'Actions', 'cmd-group-label'));
      const evBtn = document.createElement('button');
      evBtn.type = 'button';
      evBtn.className = 'cmd-item';
      evBtn.dataset.cmdFilter = q;
      evBtn.append(el('span', `Filter Events & Attacks for "${q}"`), el('small', 'Events'));
      out.push(evBtn);

      const aiBtn = document.createElement('button');
      aiBtn.type = 'button';
      aiBtn.className = 'cmd-item';
      aiBtn.dataset.cmdPrompt = cmdInput.value.trim();
      aiBtn.append(el('span', `Run Autonomous AI Prompt: "${cmdInput.value.trim()}"`), el('small', 'Chat AI'));
      out.push(aiBtn);
    }
    if (out.length === 0) out.push(el('div', 'No matching views or actions.', 'empty-state muted'));
    cmdResults.replaceChildren(...out);
  };
  const openCmdDialog = () => {
    if (!cmdDialog) return;
    cmdDialog.hidden = false;
    renderCmdResults();
    cmdInput?.focus();
    cmdInput?.select();
  };
  const closeCmdDialog = () => {
    if (cmdDialog) cmdDialog.hidden = true;
  };
  get('cmd-search-btn')?.addEventListener('click', openCmdDialog);
  cmdDialog?.addEventListener('pointerdown', (e) => {
    if (e.target === cmdDialog) closeCmdDialog();
  });
  cmdResults?.addEventListener('click', (e) => {
    const btn = e.target.closest('.cmd-item');
    if (!btn) return;
    closeCmdDialog();
    if (btn.dataset.cmdNav) {
      setView(btn.dataset.cmdNav);
    } else if (btn.dataset.cmdFilter !== undefined) {
      searchQuery = btn.dataset.cmdFilter;
      renderOverview();
      setView('events');
    } else if (btn.dataset.cmdPrompt) {
      setView('chat');
      const ci = get('chat-input');
      const cf = get('chat-form');
      if (ci && cf) {
        ci.value = btn.dataset.cmdPrompt;
        cf.requestSubmit();
      }
    }
  });

  cmdInput?.addEventListener('input', (e) => {
    searchQuery = e.target.value;
    renderCmdResults();
    renderOverview();
  });
  cmdInput?.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      closeCmdDialog();
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const first = cmdResults?.querySelector('.cmd-item');
      if (first) first.click();
      else {
        closeCmdDialog();
        setView('events');
      }
    }
  });
  document.addEventListener('keydown', (e) => {
    if ((e.key === 'j' || e.key === 'k') && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      if (cmdDialog?.hidden) openCmdDialog();
      else closeCmdDialog();
    } else if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName)) {
      e.preventDefault();
      openCmdDialog();
    }
  });

  get('refresh-btn')?.addEventListener('click', () => loadOverview(false));
  get('rerun-doctor-btn')?.addEventListener('click', () => loadOverview(true));
  get('targets-rerun-btn')?.addEventListener('click', () => loadOverview(true));
  get('open-chat-btn')?.addEventListener('click', () => setView('chat'));
  get('quick-policy-btn')?.addEventListener('click', () => setView('policies'));

  get('lang-btn')?.addEventListener('click', () => {
    lang = lang === 'en' ? 'th' : 'en';
    localStorage.setItem('redguard.lang', lang);
    applyI18nLabels();
    renderOverview();
  });

  get('logout-btn')?.addEventListener('click', signOut);

  get('settings-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const st = get('cfg-status');
    const paths = (get('cfg-honeypots').value || '').split(',').map((s) => s.trim()).filter(Boolean);
    try {
      guardCfg = await api('/api/config', {
        strict_ai: get('cfg-strict-ai').checked,
        honey_prompts: get('cfg-honey-prompts').checked,
        enforce: get('cfg-enforce').checked,
        honeypot_paths: paths,
      });
      if (st) { st.dataset.error = 'false'; st.textContent = t('settingsSaved'); }
      toast(t('settingsSaved'));
      await loadOverview(true);
    } catch (err) {
      if (st) { st.dataset.error = 'true'; st.textContent = err.message; }
    }
  });

  get('ban-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const ip = get('ban-ip').value.trim();
    const jail = get('ban-jail').value;
    const reason = get('ban-reason').value;
    if (await banAction('ban', ip, jail, reason)) {
      get('ban-ip').value = '';
      get('ban-reason').value = '';
    }
  });

  get('new-chat-btn')?.addEventListener('click', async () => {
    try {
      const th = await api('/api/agent/threads', {});
      activeThreadId = th.id;
      lastMsgSignature = '';
      await refreshAgentState();
    } catch (err) {
      if (get('chat-error')) get('chat-error').textContent = err.message;
    }
  });

  get('chat-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = get('chat-input');
    const msg = input.value.trim();
    const skill = get('chat-skill').value;
    if (!msg && !skill) return;
    get('chat-error').textContent = '';
    get('chat-error').dataset.error = 'false';
    input.value = '';
    try {
      const res = await api('/api/agent/chat/send', {
        thread_id: activeThreadId,
        message: msg || ('/' + skill),
        agent: get('chat-agent').value || undefined,
        skill: skill || undefined,
      });
      activeThreadId = res.thread_id;
      get('chat-skill').value = '';
      lastMsgSignature = '';
      await refreshAgentState();
    } catch (err) {
      get('chat-error').dataset.error = 'true';
      get('chat-error').textContent = err.message;
    }
  });

  get('task-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const goal = get('task-goal').value.trim();
    if (!goal) return;
    const st = get('task-form-status');
    try {
      const tk = await api('/api/agent/tasks', {
        goal,
        agent: get('task-agent').value,
        skill: get('task-skill').value || undefined,
      });
      get('task-goal').value = '';
      st.dataset.error = 'false';
      st.textContent = `Task ${tk.id} started`;
      await refreshAgentState();
    } catch (err) {
      st.dataset.error = 'true';
      st.textContent = err.message;
    }
  });

  get('llm-provider')?.addEventListener('change', (e) => {
    const p = e.target.value;
    if (p === 'local') {
      get('llm-endpoint').value = 'http://127.0.0.1:11434/v1';
      get('llm-model').value = 'qwen2.5:7b';
    } else if (p === 'claude') {
      get('llm-endpoint').value = 'https://api.anthropic.com';
      get('llm-model').value = 'claude-sonnet-4-20250514';
    } else if (p === 'openai_compatible') {
      get('llm-endpoint').value = 'https://api.openai.com/v1';
      get('llm-model').value = 'gpt-4.1-mini';
    } else {
      get('llm-endpoint').value = '';
      get('llm-model').value = 'builtin';
    }
  });

  get('llm-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const st = get('llm-status');
    try {
      const res = await api('/api/agent/llm', {
        provider: get('llm-provider').value,
        endpoint: get('llm-endpoint').value,
        model: get('llm-model').value,
        api_key: get('llm-apikey').value || undefined,
        temperature: Number.parseFloat(get('llm-temp').value) || 0.2,
        max_tokens: Number.parseInt(get('llm-max-tokens').value, 10) || 1800,
      });
      get('llm-apikey').value = '';
      st.dataset.error = 'false';
      st.textContent = `Saved LLM config (${res.provider}: ${res.model})`;
      await refreshAgentState();
    } catch (err) {
      st.dataset.error = 'true';
      st.textContent = err.message;
    }
  });

  get('llm-test-btn')?.addEventListener('click', async () => {
    const st = get('llm-status');
    st.dataset.error = 'false';
    st.textContent = 'Testing LLM connection…';
    try {
      const res = await api('/api/agent/llm/test', {});
      st.textContent = `Connected (${res.model}, ${res.duration_ms}ms): ${res.reply}`;
      await refreshAgentState();
    } catch (err) {
      st.dataset.error = 'true';
      st.textContent = `Test failed: ${err.message}`;
    }
  });

  get('skill-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const st = get('skill-status');
    try {
      const sk = await api('/api/agent/skills', {
        id: get('skill-id').value,
        name: get('skill-name').value,
        description: get('skill-desc').value,
        default_agent: get('skill-agent').value,
        prompt: get('skill-prompt').value,
      });
      st.dataset.error = 'false';
      st.textContent = `Saved skill /${sk.id}`;
      get('skill-form').reset();
      await refreshAgentState();
    } catch (err) {
      st.dataset.error = 'true';
      st.textContent = err.message;
    }
  });

  get('tool-play-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const out = get('tool-play-output');
    out.hidden = false;
    out.textContent = 'Running tool…';
    try {
      const args = JSON.parse(get('tool-play-args').value || '{}');
      const res = await api('/api/agent/tools/run', {
        tool: get('tool-play-select').value,
        args,
      });
      out.textContent = JSON.stringify(res, null, 2);
      await refreshAgentState();
    } catch (err) {
      out.textContent = 'Error: ' + err.message;
    }
  });

  get('mcp-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const st = get('mcp-status');
    try {
      const m = await api('/api/agent/mcp', {
        id: get('mcp-id').value,
        name: get('mcp-name').value,
        transport: get('mcp-transport').value,
        target: get('mcp-target').value,
        auth_token: get('mcp-token')?.value || undefined,
        enabled: true,
      });
      st.dataset.error = 'false';
      st.textContent = `Saved MCP ${m.name} — discovering tools…`;
      get('mcp-form').reset();
      await refreshAgentState();
      try {
        const connected = await api('/api/agent/mcp/connect', { id: m.id });
        st.dataset.error = 'false';
        st.textContent = `Connected ${connected.name} (${connected.tools_count} tools discovered)`;
      } catch (connErr) {
        st.dataset.error = 'true';
        st.textContent = `Saved ${m.name}, but connect failed: ${connErr.message}`;
      }
      await refreshAgentState();
    } catch (err) {
      st.dataset.error = 'true';
      st.textContent = err.message;
    }
  });

  get('mcp-call-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const out = get('mcp-call-output');
    const spec = get('mcp-call-select')?.value || '';
    if (!spec || !spec.includes('/')) return;
    const [serverId, ...rest] = spec.split('/');
    const toolName = rest.join('/');
    out.hidden = false;
    out.textContent = `Calling mcp:${serverId}/${toolName}…`;
    try {
      const args = JSON.parse(get('mcp-call-args').value || '{}');
      const res = await api('/api/agent/mcp/call', {
        server_id: serverId,
        tool: toolName,
        args,
      });
      out.textContent = JSON.stringify(res, null, 2);
      await refreshAgentState();
    } catch (err) {
      out.textContent = 'Error: ' + err.message;
    }
  });

  get('gov-autonomous')?.addEventListener('change', syncGovCheckboxes);

  get('gov-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const st = get('gov-status');
    try {
      await api('/api/agent/governance', {
        autonomous_mode: Boolean(get('gov-autonomous')?.checked),
        require_approval_ban: get('gov-ban').checked,
        require_approval_config: get('gov-cfg').checked,
        require_approval_notify: Boolean(get('gov-notify')?.checked),
        mask_secrets_for_llm: get('gov-mask').checked,
        allowlist_enforced: true,
        max_steps_per_task: Number.parseInt(get('gov-max-steps').value, 10) || 12,
      });
      st.dataset.error = 'false';
      st.textContent = 'Saved security guardrails';
      await refreshAgentState();
    } catch (err) {
      st.dataset.error = 'true';
      st.textContent = err.message;
    }
  });

  get('chat-autopilot-chips')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-prompt]');
    if (!btn) return;
    const input = get('chat-input');
    const form = get('chat-form');
    if (input && form) {
      input.value = btn.dataset.prompt || '';
      form.requestSubmit();
    }
  });

  // ---- Scope Filter, Assets, Asset Sync, Workspace, Administration ---------

  get('scope-filter')?.addEventListener('change', (e) => {
    scopeFilter = e.target.value || 'all';
    renderOverview();
    if (adminState) renderAssetsView(adminState);
  });

  get('assets-goto-sync-btn')?.addEventListener('click', () => setView('asset-sync'));

  get('asset-sync-btn')?.addEventListener('click', async () => {
    const st = get('sync-status');
    if (st) { st.dataset.error = 'false'; st.textContent = 'Syncing local telemetry sources…'; }
    try {
      const res = await api('/api/admin/assets/sync', {});
      toast(`Synced ${res.total || 0} asset(s) from ${(res.sources || []).length} source(s)`);
      if (st) st.textContent = `Synced at ${shortTime(res.last_synced_at)} · total=${res.total}`;
      await refreshAdminState();
    } catch (err) {
      if (st) { st.dataset.error = 'true'; st.textContent = err.message; }
      toast(err.message, true);
    }
  });

  get('ws-refresh-btn')?.addEventListener('click', () => loadWorkspaceDir(workspaceCwd));
  get('ws-up-btn')?.addEventListener('click', () => {
    if (!workspaceCwd || workspaceCwd === '.') return loadWorkspaceDir('');
    const parts = workspaceCwd.split('/').filter(Boolean);
    parts.pop();
    loadWorkspaceDir(parts.join('/'));
  });

  get('wh-clear-btn')?.addEventListener('click', () => {
    if (get('wh-id')) get('wh-id').value = '';
    get('wh-form')?.reset();
    if (get('wh-enabled')) get('wh-enabled').checked = true;
    if (get('wh-min-sev')) get('wh-min-sev').value = 'high';
  });

  get('wh-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const st = get('wh-status');
    try {
      const id = get('wh-id').value.trim();
      const urlVal = get('wh-url').value.trim();
      const body = {
        name: get('wh-name').value.trim(),
        kind: get('wh-kind').value,
        min_severity: get('wh-min-sev').value,
        enabled: get('wh-enabled').checked,
      };
      if (id) body.id = id;
      if (urlVal) body.url = urlVal;
      const saved = await api('/api/admin/webhooks', body);
      if (st) { st.dataset.error = 'false'; st.textContent = `Saved ${saved.name} (${saved.url_masked})`; }
      get('wh-id').value = '';
      get('wh-form').reset();
      if (get('wh-enabled')) get('wh-enabled').checked = true;
      await refreshAdminState();
    } catch (err) {
      if (st) { st.dataset.error = 'true'; st.textContent = err.message; }
    }
  });

  get('wh-test-all-btn')?.addEventListener('click', async () => {
    const st = get('wh-status');
    try {
      const res = await api('/api/admin/webhooks/test', {});
      const msg = `Sent test webhook(s): ${res.sent || 0} succeeded`;
      if (st) { st.dataset.error = 'false'; st.textContent = msg; }
      toast(msg);
      await refreshAdminState();
    } catch (err) {
      if (st) { st.dataset.error = 'true'; st.textContent = err.message; }
      toast(err.message, true);
    }
  });

  get('wh-summary-all-btn')?.addEventListener('click', async () => {
    const st = get('wh-status');
    try {
      const res = await api('/api/admin/webhooks/summary', {});
      const msg = `Sent findings summary to ${res.sent || 0} webhook(s)`;
      if (st) { st.dataset.error = 'false'; st.textContent = msg; }
      toast(msg);
      await refreshAdminState();
    } catch (err) {
      if (st) { st.dataset.error = 'true'; st.textContent = err.message; }
      toast(err.message, true);
    }
  });

  get('cb-enabled')?.addEventListener('change', (e) => {
    const on = e.target.checked;
    if (!on) {
      if (get('cb-tg-enabled')) get('cb-tg-enabled').checked = false;
      if (get('cb-line-enabled')) get('cb-line-enabled').checked = false;
      if (get('cb-slack-enabled')) get('cb-slack-enabled').checked = false;
    }
  });

  get('cb-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const st = get('cb-status');
    const sev = get('cb-min-sev')?.value || 'high';
    const body = {
      telegram_enabled: Boolean(get('cb-tg-enabled')?.checked),
      telegram_chat_id: (get('cb-tg-chat')?.value || '').trim(),
      telegram_min_severity: sev,
      line_enabled: Boolean(get('cb-line-enabled')?.checked),
      line_to: (get('cb-line-target')?.value || '').trim(),
      line_min_severity: sev,
      slack_enabled: Boolean(get('cb-slack-enabled')?.checked),
      slack_min_severity: sev,
    };
    const tgTok = (get('cb-tg-token')?.value || '').trim();
    const lineTok = (get('cb-line-token')?.value || '').trim();
    const slackUrl = (get('cb-slack-url')?.value || '').trim();
    if (tgTok) body.telegram_bot_token = tgTok;
    if (lineTok) body.line_channel_token = lineTok;
    if (slackUrl) body.slack_webhook_url = slackUrl;
    try {
      await api('/api/admin/chatbot', body);
      if (get('cb-tg-token')) get('cb-tg-token').value = '';
      if (get('cb-line-token')) get('cb-line-token').value = '';
      if (get('cb-slack-url')) get('cb-slack-url').value = '';
      adminFormHydrated = false;
      if (st) { st.dataset.error = 'false'; st.textContent = 'Saved outbound Chat bot settings (secrets masked)'; }
      await refreshAdminState();
    } catch (err) {
      if (st) { st.dataset.error = 'true'; st.textContent = err.message; }
    }
  });

  get('cb-test-btn')?.addEventListener('click', async () => {
    const st = get('cb-status');
    try {
      const res = await api('/api/admin/chatbot/test', {});
      const msg = `Chat bot test: ${res.sent || 0} channel(s) succeeded`;
      if (st) { st.dataset.error = 'false'; st.textContent = msg; }
      toast(msg);
      await refreshAdminState();
    } catch (err) {
      if (st) { st.dataset.error = 'true'; st.textContent = err.message; }
      toast(err.message, true);
    }
  });

  get('cb-summary-btn')?.addEventListener('click', async () => {
    const st = get('cb-status');
    try {
      const res = await api('/api/admin/chatbot/summary', {});
      const msg = `Chat bot summary: ${res.sent || 0} channel(s) succeeded`;
      if (st) { st.dataset.error = 'false'; st.textContent = msg; }
      toast(msg);
      await refreshAdminState();
    } catch (err) {
      if (st) { st.dataset.error = 'true'; st.textContent = err.message; }
      toast(err.message, true);
    }
  });

  get('logs-refresh-btn')?.addEventListener('click', () => refreshAdminState());
  get('logs-level-filter')?.addEventListener('change', () => refreshAdminState());
  get('logs-cat-filter')?.addEventListener('change', () => refreshAdminState());
  get('logs-search')?.addEventListener('input', () => refreshAdminState());

  get('sys-settings-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const st = get('sys-settings-status');
    try {
      const res = await api('/api/admin/settings', {
        default_check_mode: get('sys-check-mode').value,
        online_lookup_enabled: Boolean(get('sys-online').checked),
        external_tools_enabled: Boolean(get('sys-ext-tools').checked),
        log_retention_limit: Number.parseInt(get('sys-log-limit').value, 10) || 500,
        overview_ttl_secs: Number.parseInt(get('sys-ttl').value, 10) || 10,
        language: get('sys-lang').value,
        theme: get('sys-theme').value,
      });
      document.documentElement.classList.toggle('theme-slate', res.theme === 'slate');
      if (res.language === 'en' || res.language === 'th') {
        lang = res.language;
        localStorage.setItem('redguard.lang', lang);
        applyI18nLabels();
      }
      adminFormHydrated = false;
      if (st) { st.dataset.error = 'false'; st.textContent = 'Saved System Settings'; }
      toast('System settings updated');
      await Promise.all([refreshAdminState(), loadOverview(true)]);
    } catch (err) {
      if (st) { st.dataset.error = 'true'; st.textContent = err.message; }
    }
  });
}

// ---- Assets, Asset Sync, Workspace & Administration Renderers -------------

function renderSchedulesList(st) {
  const list = st.schedules || [];
  if (get('sched-count-pill')) get('sched-count-pill').textContent = String(list.length);
  const ul = get('chat-schedules-list');
  if (!ul) return;
  if (!list.length) {
    ul.replaceChildren(el('li', 'No active schedules', 'muted'));
    return;
  }
  ul.replaceChildren(...list.map((sc) => {
    const li = document.createElement('li');
    li.className = 'wh-card';
    const top = el('div', null, 'wh-card-top');
    top.append(
      el('strong', `${sc.id} (${sc.kind})`),
      pill(`${Math.round((sc.every_secs || 0) / 60)}m`, 'ok'),
    );
    const meta = el(
      'small',
      `notify: ${sc.notify || 'none'} (>= ${sc.min_severity}) · next: ${shortTime(sc.next_run_at)} · runs: ${sc.runs || 0}`,
      'muted',
    );
    const cancelBtn = el('button', 'Cancel', 'secondary small');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', async () => {
      try {
        await api('/api/autopilot/schedules/cancel', { id: sc.id });
        toast(`Cancelled schedule ${sc.id}`);
        await refreshAgentState();
      } catch (err) {
        toast(err.message, true);
      }
    });
    li.append(top, meta, cancelBtn);
    return li;
  }));
}

async function refreshAdminState() {
  try {
    const lv = get('logs-level-filter')?.value || 'all';
    const cat = get('logs-cat-filter')?.value || 'all';
    const q = (get('logs-search')?.value || '').trim();
    const params = new URLSearchParams();
    if (lv !== 'all') params.set('level', lv);
    if (cat !== 'all') params.set('category', cat);
    if (q) params.set('q', q);
    const qs = params.toString();
    const st = await api('/api/admin/state' + (qs ? '?' + qs : ''));
    adminState = st;
    renderAdminState(st);
  } catch (err) {
    if (err.message !== 'session') console.warn('admin state error:', err);
  }
}

function renderAdminState(st) {
  hydrateScopeOptions();
  document.documentElement.classList.toggle('theme-slate', st.settings?.theme === 'slate');

  if (get('nav-webhooks-count')) get('nav-webhooks-count').textContent = numFmt.format((st.webhooks || []).length);
  if (get('nav-logs-count')) get('nav-logs-count').textContent = numFmt.format((st.logs || []).length);
  if (get('nav-assets-count')) get('nav-assets-count').textContent = numFmt.format(st.asset_sync?.total || 0);

  renderAssetsView(st);
  renderAssetSyncView(st);
  renderWebhooksView(st);
  renderChatbotView(st);
  renderLogsView(st);
  renderSystemSettingsView(st);
  if (!adminFormHydrated) {
    hydrateAdminForms(st);
    adminFormHydrated = true;
  }
}

function renderAssetsView(st) {
  const sync = st.asset_sync || { assets: [] };
  const term = searchQuery.trim().toLowerCase();
  const filtered = (sync.assets || []).filter((a) =>
    scopeAllowsSource(a.source, `${a.name} ${a.kind} ${a.detail}`)
    && (!term || `${a.id} ${a.name} ${a.kind} ${a.source} ${a.detail}`.toLowerCase().includes(term)),
  );
  if (get('assets-total-kpi')) get('assets-total-kpi').textContent = numFmt.format(filtered.length);
  if (get('assets-high-kpi')) {
    const hi = filtered.filter((a) => a.severity === 'critical' || a.severity === 'high').reduce((n, a) => n + (a.findings_count || 0), 0);
    get('assets-high-kpi').textContent = numFmt.format(hi);
  }
  if (get('assets-svc-kpi')) {
    get('assets-svc-kpi').textContent = numFmt.format(filtered.filter((a) => a.kind === 'service' || a.kind === 'jail').length);
  }
  if (get('assets-sync-kpi')) {
    get('assets-sync-kpi').textContent = sync.last_synced_at ? shortTime(sync.last_synced_at) : '—';
  }
  const body = get('assets-body');
  if (!body) return;
  body.replaceChildren(...(filtered.length ? filtered.map((a) => {
    const tr = document.createElement('tr');
    const stCls = a.status === 'alert' ? 'bad' : (a.status === 'error' || a.status === 'banned') ? 'warn' : 'ok';
    tr.append(
      cell(a.id, 'mono nowrap'),
      cell(a.kind),
      cell(a.name, 'mono'),
      cell(a.detail),
      cell(a.source, 'mono'),
      cell(numFmt.format(a.findings_count || 0), 'nowrap'),
      cell(pill(a.status, stCls)),
    );
    return tr;
  }) : [(() => {
    const tr = document.createElement('tr');
    const td = cell('No synced assets matching current scope — click Sync Local Assets in Asset Sync', 'empty-state muted');
    td.colSpan = 7;
    tr.append(td);
    return tr;
  })()]));
}

function renderAssetSyncView(st) {
  const s = st.asset_sync || {};
  if (get('sync-last-at')) get('sync-last-at').textContent = s.last_synced_at ? shortTime(s.last_synced_at) : '—';
  if (get('sync-added')) get('sync-added').textContent = numFmt.format((s.added || []).length);
  if (get('sync-changed')) get('sync-changed').textContent = numFmt.format((s.changed || []).length);
  if (get('sync-removed')) get('sync-removed').textContent = numFmt.format((s.removed || []).length);
  if (get('sync-total-pill')) get('sync-total-pill').textContent = String(s.total || 0);
  if (get('sync-sources-count')) get('sync-sources-count').textContent = String((s.sources || []).length);

  const ul = get('sync-sources-list');
  if (ul) {
    const srcs = s.sources || [];
    ul.replaceChildren(...(srcs.length ? srcs.map((src) => {
      const li = document.createElement('li');
      const row = el('div', null, 'feed-row');
      row.append(el('span', src, 'mono'), pill('local read-only', 'ok'));
      li.append(row);
      return li;
    }) : [el('li', 'No sync executed yet — press Sync Local Assets', 'empty-state muted')]));
  }
  if (get('sync-status') && s.last_synced_at) {
    const added = (s.added || []).length;
    const changed = (s.changed || []).length;
    const removed = (s.removed || []).length;
    get('sync-status').textContent = `Last synced ${shortTime(s.last_synced_at)}: ${s.total || 0} asset(s) (+${added} added, ~${changed} changed, -${removed} removed).`;
  }
}

async function loadWorkspaceDir(relDir) {
  workspaceCwd = relDir || '';
  const body = get('ws-list-body');
  if (body) body.replaceChildren((() => {
    const tr = document.createElement('tr');
    const td = cell('Loading workspace…', 'empty-state muted');
    td.colSpan = 4;
    tr.append(td);
    return tr;
  })());
  try {
    const qs = workspaceCwd ? `?dir=${encodeURIComponent(workspaceCwd)}` : '';
    const data = await api('/api/admin/workspace' + qs);
    if (get('ws-cwd-label')) get('ws-cwd-label').textContent = data.dir ? `./${data.dir}` : '.';
    if (get('ws-root-label')) get('ws-root-label').textContent = `read-only · ${data.root || ''}`;
    const entries = data.entries || [];
    if (body) {
      body.replaceChildren(...(entries.length ? entries.map((ent) => {
        const tr = document.createElement('tr');
        const btn = el('button', ent.kind === 'dir' ? 'Open' : 'View', 'secondary small');
        btn.type = 'button';
        btn.addEventListener('click', () => {
          if (ent.kind === 'dir') loadWorkspaceDir(ent.path);
          else openWorkspaceFile(ent.path);
        });
        tr.append(
          cell(ent.name + (ent.kind === 'dir' ? '/' : ''), 'mono'),
          cell(ent.kind),
          cell(ent.kind === 'file' ? `${numFmt.format(ent.size || 0)} B` : '—', 'nowrap'),
          cell(btn),
        );
        return tr;
      }) : [(() => {
        const tr = document.createElement('tr');
        const td = cell('Directory is empty (or contains only excluded symlinks/token file)', 'empty-state muted');
        td.colSpan = 4;
        tr.append(td);
        return tr;
      })()]));
    }
  } catch (err) {
    if (body) {
      const tr = document.createElement('tr');
      const td = cell(`Error: ${err.message}`, 'empty-state muted');
      td.colSpan = 4;
      tr.append(td);
      body.replaceChildren(tr);
    }
  }
}

async function openWorkspaceFile(relPath) {
  const pre = get('ws-file-content');
  const meta = get('ws-file-meta');
  if (meta) meta.textContent = `Loading ${relPath}…`;
  try {
    const data = await api(`/api/admin/workspace/file?path=${encodeURIComponent(relPath)}`);
    if (meta) {
      meta.textContent = `${data.path} · ${numFmt.format(data.total_size || 0)} B${data.truncated ? ' (truncated at 64 KiB)' : ''}`;
    }
    if (get('ws-masked-pill')) get('ws-masked-pill').hidden = false;
    if (pre) pre.textContent = data.content || '';
  } catch (err) {
    if (meta) meta.textContent = `${relPath} · blocked/unreadable`;
    if (get('ws-masked-pill')) get('ws-masked-pill').hidden = true;
    if (pre) pre.textContent = `Error: ${err.message}`;
  }
}

function renderWebhooksView(st) {
  const list = st.webhooks || [];
  if (get('wh-count-pill')) get('wh-count-pill').textContent = String(list.length);
  const box = get('wh-list');
  if (!box) return;
  if (!list.length) {
    box.replaceChildren(el('p', 'No webhooks configured yet', 'muted'));
    return;
  }
  box.replaceChildren(...list.map((wh) => {
    const card = el('div', null, 'wh-card');
    const top = el('div', null, 'wh-card-top');
    const left = el('div', null, 'row-gap');
    left.append(
      el('strong', wh.name),
      pill(wh.kind, ''),
      badge(wh.min_severity),
      pill(wh.enabled ? 'enabled' : 'disabled', wh.enabled ? 'ok' : ''),
    );
    const acts = el('div', null, 'wh-card-actions');
    const editBtn = el('button', 'Edit', 'secondary small');
    editBtn.type = 'button';
    editBtn.addEventListener('click', () => {
      if (get('wh-id')) get('wh-id').value = wh.id;
      if (get('wh-name')) get('wh-name').value = wh.name;
      if (get('wh-kind')) get('wh-kind').value = wh.kind;
      if (get('wh-min-sev')) get('wh-min-sev').value = wh.min_severity;
      if (get('wh-enabled')) get('wh-enabled').checked = Boolean(wh.enabled);
      if (get('wh-url')) {
        get('wh-url').value = '';
        get('wh-url').placeholder = `Current: ${wh.url_masked} (leave blank to keep)`;
      }
    });
    const testBtn = el('button', 'Test', 'secondary small');
    testBtn.type = 'button';
    testBtn.addEventListener('click', async () => {
      try {
        const res = await api('/api/admin/webhooks/test', { id: wh.id });
        toast(`Test sent to ${wh.host}: ${res.sent} ok`);
        await refreshAdminState();
      } catch (err) { toast(err.message, true); }
    });
    const sumBtn = el('button', 'Summary', 'secondary small');
    sumBtn.type = 'button';
    sumBtn.addEventListener('click', async () => {
      try {
        const res = await api('/api/admin/webhooks/summary', { id: wh.id });
        toast(`Summary sent to ${wh.host}: ${res.sent} ok`);
        await refreshAdminState();
      } catch (err) { toast(err.message, true); }
    });
    const delBtn = el('button', 'Delete', 'secondary small');
    delBtn.type = 'button';
    delBtn.addEventListener('click', async () => {
      if (!confirm(`Delete webhook "${wh.name}"?`)) return;
      try {
        await api('/api/admin/webhooks/delete', { id: wh.id });
        await refreshAdminState();
      } catch (err) { toast(err.message, true); }
    });
    acts.append(editBtn, testBtn, sumBtn, delBtn);
    top.append(left, acts);
    const meta = el('div', `URL: ${wh.url_masked} · Last: ${wh.last_status || 'never'}${wh.last_error ? ' · ' + wh.last_error : ''}`, 'muted mono');
    card.append(top, meta);
    return card;
  }));
}

function renderChatbotView(st) {
  const cb = st.chatbot || {};
  if (get('cb-tg-mask')) {
    get('cb-tg-mask').textContent = cb.telegram_has_token ? `configured (${cb.telegram_token_preview})` : 'not configured';
  }
  if (get('cb-line-mask')) {
    get('cb-line-mask').textContent = cb.line_has_token ? `configured (${cb.line_token_preview})` : 'not configured';
  }
  if (get('cb-slack-mask')) {
    get('cb-slack-mask').textContent = cb.slack_has_webhook ? cb.slack_webhook_masked : 'not configured';
  }
  if (get('cb-status') && cb.last_status && !get('cb-status').textContent) {
    get('cb-status').textContent = `Last outbound status: ${cb.last_status}${cb.last_error ? ' (' + cb.last_error + ')' : ''}`;
  }
}

function renderLogsView(st) {
  const logs = st.logs || [];
  const cap = st.settings?.log_retention_limit || 500;
  if (get('logs-meta-pill')) get('logs-meta-pill').textContent = `${logs.length} / ${cap}`;
  const body = get('logs-body');
  if (!body) return;
  body.replaceChildren(...(logs.length ? logs.map((entry) => {
    const tr = document.createElement('tr');
    const lvCls = entry.level === 'error' ? 'bad' : entry.level === 'warn' ? 'warn' : 'ok';
    const msgCell = document.createElement('td');
    msgCell.append(el('span', entry.message));
    if (entry.detail) msgCell.append(el('div', entry.detail, 'muted mono'));
    tr.append(
      cell('#' + entry.id, 'mono nowrap'),
      cell(shortTime(entry.ts), 'mono nowrap'),
      cell(pill(entry.level, lvCls)),
      cell(entry.category, 'mono nowrap'),
      msgCell,
    );
    return tr;
  }) : [(() => {
    const tr = document.createElement('tr');
    const td = cell('No matching log entries recorded', 'empty-state muted');
    td.colSpan = 5;
    tr.append(td);
    return tr;
  })()]));
}

function renderSystemSettingsView(st) {
  const dl = get('sys-scope-summary');
  const sc = st.scope;
  if (dl && sc) {
    const rows = [
      ['Listen Address', `${sc.listen} (allow_remote=${sc.allow_remote})`],
      ['Dashboard Mode', sc.read_only ? 'read-only' : 'read-write (CSRF + Origin enforced)'],
      ['Access Log', sc.access_log || '-'],
      ['SSH Auth Source', sc.auth_source || '-'],
      ['Audit Log', sc.audit_log || '-'],
      ['Fail2ban Jails', (sc.jails || []).join(', ') || '-'],
      ['FIM Baseline', sc.fim_baseline || 'not configured'],
      ['Web Roots', (sc.web_roots || []).join(', ') || 'not configured'],
      ['Never-Ban Allowlist', (sc.allow || []).join(', ') || 'loopback + SSH session'],
    ];
    dl.replaceChildren(...rows.map(([k, v]) => {
      const box = document.createElement('div');
      box.append(el('dt', k), el('dd', v));
      return box;
    }));
  }
}

function hydrateAdminForms(st) {
  const cb = st.chatbot || {};
  if (get('cb-enabled')) get('cb-enabled').checked = Boolean(cb.telegram_enabled || cb.line_enabled || cb.slack_enabled);
  if (get('cb-min-sev')) get('cb-min-sev').value = cb.telegram_min_severity || 'high';
  if (get('cb-tg-enabled')) get('cb-tg-enabled').checked = Boolean(cb.telegram_enabled);
  if (get('cb-tg-chat')) get('cb-tg-chat').value = cb.telegram_chat_id || '';
  if (get('cb-line-enabled')) get('cb-line-enabled').checked = Boolean(cb.line_enabled);
  if (get('cb-line-target')) get('cb-line-target').value = cb.line_to || '';
  if (get('cb-slack-enabled')) get('cb-slack-enabled').checked = Boolean(cb.slack_enabled);

  const ss = st.settings || {};
  if (get('sys-check-mode')) get('sys-check-mode').value = ss.default_check_mode || 'standard';
  if (get('sys-log-limit')) get('sys-log-limit').value = String(ss.log_retention_limit || 500);
  if (get('sys-ttl')) get('sys-ttl').value = String(ss.overview_ttl_secs || 10);
  if (get('sys-lang')) get('sys-lang').value = ss.language || lang;
  if (get('sys-theme')) get('sys-theme').value = ss.theme || 'light';
  if (get('sys-online')) get('sys-online').checked = Boolean(ss.online_lookup_enabled);
  if (get('sys-ext-tools')) get('sys-ext-tools').checked = Boolean(ss.external_tools_enabled);
}

// ---- Theme mode, collapsible nav groups & account menu --------------------
// Client-side preferences only (localStorage); nothing here talks to the server
// except Sign out, which uses the existing POST /logout.

const THEME_MODE_KEY = 'redguard.themeMode';
const THEME_MODES = ['light', 'dark', 'system'];
const NAV_COLLAPSED_KEY = 'redguard.navCollapsed';
const darkQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

function readThemeMode() {
  const v = localStorage.getItem(THEME_MODE_KEY);
  return THEME_MODES.includes(v) ? v : 'system';
}

function applyThemeMode(mode) {
  const dark = mode === 'dark' || (mode === 'system' && Boolean(darkQuery?.matches));
  document.documentElement.classList.toggle('theme-dark', dark);
  document.documentElement.dataset.themeMode = mode;
  for (const item of document.querySelectorAll('[data-theme-mode]')) {
    item.setAttribute('aria-checked', String(item.dataset.themeMode === mode));
  }
}

function setThemeMode(mode) {
  if (!THEME_MODES.includes(mode)) return;
  localStorage.setItem(THEME_MODE_KEY, mode);
  applyThemeMode(mode);
}

function readCollapsedGroups() {
  try {
    const v = JSON.parse(localStorage.getItem(NAV_COLLAPSED_KEY) || '[]');
    return Array.isArray(v) ? v.filter((x) => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

function setNavGroupCollapsed(group, collapsed) {
  group.classList.toggle('collapsed', collapsed);
  group.querySelector('.nav-label')?.setAttribute('aria-expanded', String(!collapsed));
  const items = group.querySelector('.nav-group-items');
  if (items) items.hidden = collapsed;
  const ids = new Set(readCollapsedGroups());
  if (collapsed) ids.add(group.dataset.group); else ids.delete(group.dataset.group);
  localStorage.setItem(NAV_COLLAPSED_KEY, JSON.stringify([...ids]));
}

function initNavGroups() {
  const collapsed = new Set(readCollapsedGroups());
  for (const group of document.querySelectorAll('.nav-group[data-group]')) {
    const hasActive = Boolean(group.querySelector('.nav-item.active'));
    if (collapsed.has(group.dataset.group) && !hasActive) setNavGroupCollapsed(group, true);
    group.querySelector('.nav-label')?.addEventListener('click', () => {
      setNavGroupCollapsed(group, !group.classList.contains('collapsed'));
    });
  }
}

async function signOut() {
  try { await api('/logout', {}); } catch { /* the session is gone either way */ }
  location.href = '/login';
}

function initAccountMenu() {
  const btn = get('account-btn');
  const menu = get('account-menu');
  if (!btn || !menu) return;
  const items = () => [...menu.querySelectorAll('[role^="menuitem"]')];

  const close = (focusTrigger) => {
    if (menu.hidden) return;
    menu.hidden = true;
    btn.setAttribute('aria-expanded', 'false');
    if (focusTrigger) btn.focus();
  };
  const open = (focusLast) => {
    menu.hidden = false;
    btn.setAttribute('aria-expanded', 'true');
    const list = items();
    const checked = list.find((i) => i.getAttribute('aria-checked') === 'true');
    (focusLast ? list[list.length - 1] : (checked || list[0]))?.focus();
  };

  btn.addEventListener('click', () => (menu.hidden ? open(false) : close(true)));
  btn.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      open(e.key === 'ArrowUp');
    }
  });

  menu.addEventListener('keydown', (e) => {
    const list = items();
    const idx = list.indexOf(document.activeElement);
    const move = (i) => list[(i + list.length) % list.length]?.focus();
    if (e.key === 'ArrowDown') { e.preventDefault(); move(idx + 1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); move(idx - 1); }
    else if (e.key === 'Home') { e.preventDefault(); move(0); }
    else if (e.key === 'End') { e.preventDefault(); move(list.length - 1); }
    else if (e.key === 'Escape') { e.preventDefault(); close(true); }
    else if (e.key === 'Tab') { close(false); }
  });

  menu.addEventListener('click', (e) => {
    const item = e.target.closest('[role^="menuitem"]');
    if (!item) return;
    if (item.dataset.themeMode) {
      setThemeMode(item.dataset.themeMode);
      return;
    }
    const action = item.dataset.accountAction;
    close(action !== 'preferences' && action !== 'governance');
    if (action === 'governance') {
      setView('governance');
      document.querySelector('.nav-item[data-nav="governance"]')?.focus();
    } else if (action === 'preferences') {
      setView('settings');
      document.querySelector('.nav-item[data-nav="settings"]')?.focus();
    } else if (action === 'signout') {
      signOut();
    }
  });

  document.addEventListener('pointerdown', (e) => {
    if (!menu.hidden && !menu.contains(e.target) && !btn.contains(e.target)) close(false);
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !menu.hidden) close(true);
  });
}

applyThemeMode(readThemeMode());
darkQuery?.addEventListener('change', () => {
  if (readThemeMode() === 'system') applyThemeMode('system');
});

async function start() {
  applyI18nLabels();
  wireEvents();
  applyThemeMode(readThemeMode());
  initNavGroups();
  initAccountMenu();
  try {
    session = await api('/api/session');
  } catch {
    return;
  }
  await Promise.all([loadOverview(false), refreshAgentState(), refreshAdminState()]);
  overviewTimer = setInterval(() => { if (!document.hidden) loadOverview(false); }, 15000);
}

document.addEventListener('DOMContentLoaded', start);
