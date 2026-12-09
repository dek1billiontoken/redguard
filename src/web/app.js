// redguard dashboard. Every value from the server is set as text (never as
// HTML): request lines and user names in it are written by attackers.
'use strict';

const I18N = {
  en: {
    loading: 'Loading…',
    updated: 'Updated',
    refresh: 'Refresh',
    rerun: 'Re-run host check',
    logout: 'Log out',
    lang: 'ไทย',
    banned: 'Banned now',
    bannedSub: 'IPs in fail2ban jails',
    webAttackers: 'Web attackers',
    webSub: 'in the access log',
    sshAttackers: 'SSH attackers',
    sshSub: '5+ failed logins',
    hostCheck: 'Host check',
    high: 'HIGH',
    warn: 'warn',
    ok: 'ok',
    skip: 'not checked',
    settingsTitle: 'Guard settings (redguard.toml)',
    settingsDesc: 'Changes apply to the dashboard immediately and save to redguard.toml.',
    strictAi: 'Strict AI preset (--strict-ai)',
    honeyPrompts: 'AI honey-prompts (--honey-prompts)',
    enforceMode: 'Enforce mode (--enforce)',
    honeypotPaths: 'Honeypot paths (comma-separated)',
    saveSettings: 'Save settings',
    settingsSaved: 'Saved to redguard.toml',
    banTitle: 'Ban an IP',
    banDesc: 'Banned through fail2ban: the jail\'s bantime ends it. Loopback, your own address and allowlisted IPs are refused.',
    ip: 'IP address',
    reason: 'Reason',
    jail: 'Jail',
    ban: 'Ban',
    unban: 'Unban',
    bannedTitle: 'Banned IPs',
    since: 'Banned',
    noBans: 'No IP is banned in this jail.',
    notByRedguard: 'banned outside redguard',
    jailError: 'Can\'t read jail',
    webTitle: 'Attacks on the website',
    webDesc: 'From the end of the access log, worst first.',
    requests: 'Requests',
    what: 'What',
    samples: 'Requests seen',
    shellAlert: 'web shell answered',
    sshTitle: 'SSH login failures',
    sshDesc: 'IPs with 5 or more failed logins in the auth log.',
    failures: 'Failures',
    users: 'Users tried',
    doctorTitle: 'Host check (doctor)',
    doctorDesc: 'Read-only. Fix HIGH first.',
    fix: 'fix',
    actionsTitle: 'Recent actions',
    actionsDesc: 'Everything redguard did, from the audit log, newest first.',
    time: 'When',
    action: 'Action',
    target: 'Target',
    result: 'Result',
    undo: 'Undo with',
    done: 'done',
    failed: 'failed',
    none: 'Nothing here.',
    noAttackers: 'No attacking IP found.',
    cantRead: 'Can\'t read',
    readOnly: 'Read-only dashboard: ban and unban are off.',
    confirmBan: 'Ban {ip} in jail "{jail}"?',
    confirmUnban: 'Lift the ban on {ip} in jail "{jail}"?',
    bannedOk: '{ip} banned in {jail}.',
    unbannedOk: 'Ban on {ip} lifted in {jail}.',
    isBanned: 'banned',
    sessionGone: 'Your session ended: log in again.',
    more: '{n} more not shown',
    checkedAgo: 'checked {ago}',
    fimTitle: 'File integrity (FIM)',
    fimClean: 'No changes in {n} recorded file(s).',
    fimDesc: 'Baseline:',
    webshellTitle: 'Web shell scan',
    webshellClean: 'No web shell found.',
    webshellDesc: 'Roots:',
    path: 'Path',
    status: 'Status',
    reasons: 'Reasons',
  },
  th: {
    loading: 'กำลังโหลด…',
    updated: 'อัปเดต',
    refresh: 'รีเฟรช',
    rerun: 'ตรวจเครื่องใหม่',
    logout: 'ออกจากระบบ',
    lang: 'EN',
    banned: 'แบนอยู่ตอนนี้',
    bannedSub: 'IP ใน jail ของ fail2ban',
    webAttackers: 'ผู้โจมตีเว็บ',
    webSub: 'ใน access log',
    sshAttackers: 'ผู้โจมตี SSH',
    sshSub: 'login ผิด 5 ครั้งขึ้นไป',
    hostCheck: 'ตรวจเครื่อง',
    high: 'HIGH',
    warn: 'เตือน',
    ok: 'ปกติ',
    skip: 'ไม่ได้ตรวจ',
    settingsTitle: 'ตั้งค่าการป้องกัน (redguard.toml)',
    settingsDesc: 'มีผลกับหน้าเว็บทันทีและบันทึกลงไฟล์ redguard.toml',
    strictAi: 'โหมดเข้มงวดรับมือ AI (--strict-ai)',
    honeyPrompts: 'เส้นทางล่อ AI (--honey-prompts)',
    enforceMode: 'โหมดบังคับแบน (--enforce)',
    honeypotPaths: 'Honeypot paths (คั่นด้วยจุลภาค)',
    saveSettings: 'บันทึกการตั้งค่า',
    settingsSaved: 'บันทึกลง redguard.toml แล้ว',
    banTitle: 'แบน IP',
    banDesc: 'แบนผ่าน fail2ban หมดอายุตาม bantime ของ jail ไม่ยอมแบน loopback, IP ของคุณเอง และ IP ใน allowlist',
    ip: 'IP',
    reason: 'เหตุผล',
    jail: 'Jail',
    ban: 'แบน',
    unban: 'ปลดแบน',
    bannedTitle: 'IP ที่ถูกแบน',
    since: 'แบนเมื่อ',
    noBans: 'ไม่มี IP ถูกแบนใน jail นี้',
    notByRedguard: 'แบนจากที่อื่น ไม่ใช่ redguard',
    jailError: 'อ่าน jail ไม่ได้',
    webTitle: 'การโจมตีหน้าเว็บ',
    webDesc: 'จากท้าย access log เรียงจากหนักสุด',
    requests: 'คำขอ',
    what: 'ทำอะไร',
    samples: 'คำขอที่เห็น',
    shellAlert: 'web shell ตอบกลับ',
    sshTitle: 'Login SSH ล้มเหลว',
    sshDesc: 'IP ที่ login ผิด 5 ครั้งขึ้นไปใน auth log',
    failures: 'ครั้ง',
    users: 'ชื่อผู้ใช้ที่ลอง',
    doctorTitle: 'ตรวจเครื่อง (doctor)',
    doctorDesc: 'อ่านอย่างเดียว แก้ HIGH ก่อน',
    fix: 'วิธีแก้',
    actionsTitle: 'สิ่งที่ redguard ทำล่าสุด',
    actionsDesc: 'ทุก action จาก audit log ใหม่สุดก่อน',
    time: 'เมื่อ',
    action: 'การกระทำ',
    target: 'เป้าหมาย',
    result: 'ผล',
    undo: 'ย้อนกลับด้วย',
    done: 'สำเร็จ',
    failed: 'ล้มเหลว',
    none: 'ไม่มีข้อมูล',
    noAttackers: 'ไม่พบ IP ที่โจมตี',
    cantRead: 'อ่านไม่ได้',
    readOnly: 'โหมดดูอย่างเดียว: แบนและปลดแบนไม่ได้',
    confirmBan: 'แบน {ip} ใน jail "{jail}"?',
    confirmUnban: 'ปลดแบน {ip} ใน jail "{jail}"?',
    bannedOk: 'แบน {ip} ใน {jail} แล้ว',
    unbannedOk: 'ปลดแบน {ip} ใน {jail} แล้ว',
    isBanned: 'แบนแล้ว',
    sessionGone: 'หมดเวลาใช้งาน: เข้าสู่ระบบใหม่',
    more: 'มีอีก {n} รายการที่ไม่ได้แสดง',
    checkedAgo: 'ตรวจเมื่อ {ago}',
    fimTitle: 'ความสมบูรณ์ไฟล์ (FIM)',
    fimClean: 'ไม่พบการเปลี่ยนแปลงใน {n} ไฟล์ที่บันทึกไว้',
    fimDesc: 'Baseline:',
    webshellTitle: 'ตรวจหา Web shell',
    webshellClean: 'ไม่พบ web shell',
    webshellDesc: 'โฟลเดอร์:',
    path: 'เส้นทางไฟล์',
    status: 'สถานะ',
    reasons: 'สาเหตุ',
  },
};

let lang = localStorage.getItem('redguard.lang') ||
  ((navigator.language || '').toLowerCase().startsWith('th') ? 'th' : 'en');
let session = null;
let data = null;
let guardCfg = null;

function t(key, vars) {
  let s = (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key;
  for (const [k, v] of Object.entries(vars || {})) s = s.split('{' + k + '}').join(String(v));
  return s;
}

// Builds an element. Children that are not nodes become text nodes.
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of kids.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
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

function when(ts) {
  if (!ts) return '';
  return el('span', { title: new Date(ts * 1000).toLocaleString(lang) }, ago(ts));
}

const LEVEL = {
  high: { icon: '✕', cls: 'high' },
  warn: { icon: '!', cls: 'warn' },
  ok: { icon: '✓', cls: 'ok' },
  skip: { icon: '–', cls: 'skip' },
};
function badge(level) {
  const l = LEVEL[level] || LEVEL.skip;
  return el('span', { class: 'badge ' + l.cls }, el('span', { class: 'icon', 'aria-hidden': 'true' }, l.icon), t(level));
}

function toast(msg, bad) {
  document.querySelectorAll('.toast').forEach((n) => n.remove());
  const n = el('div', { class: 'toast' + (bad ? ' bad' : ''), role: 'status' }, msg);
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

async function load(refresh, force) {
  try {
    const [ov, cfg] = await Promise.all([
      api('/api/overview' + (refresh ? '?refresh=1' : '')),
      api('/api/config'),
    ]);
    data = ov;
    guardCfg = cfg;
    render(force);
  } catch (e) {
    if (e.message !== 'session') toast(e.message, true);
  }
}

async function act(kind, ip, jail, reason) {
  const ask = kind === 'ban' ? t('confirmBan', { ip, jail }) : t('confirmUnban', { ip, jail });
  if (!confirm(ask)) return false;
  try {
    await api('/api/' + kind, { ip, jail, reason: reason || '' });
    toast(kind === 'ban' ? t('bannedOk', { ip, jail }) : t('unbannedOk', { ip, jail }));
    await load(false, true);
    return true;
  } catch (e) {
    if (e.message !== 'session') toast(e.message, true);
    return false;
  }
}

// Request lines as the attacker meant them (%27 -> '), shown as text only.
function decoded(s) {
  let out = s;
  for (let i = 0; i < 2; i++) {
    try { out = decodeURIComponent(out); } catch (e) { break; }
  }
  return out;
}

function bannedSet() {
  const s = new Set();
  for (const j of (data && data.jails) || []) for (const b of j.bans || []) s.add(b.ip);
  return s;
}

function canAct() {
  return session && !session.read_only;
}

// ---------------------------------------------------------------- parts

function topBar() {
  return el('header', { class: 'top' },
    el('h1', {}, el('span', { class: 'mark', 'aria-hidden': 'true' }), 'redguard',
      el('span', { class: 'hostname' }, data ? data.host : '')),
    el('span', { class: 'spacer' }),
    el('span', { class: 'updated' }, data ? t('updated') + ' ' + new Date(data.time * 1000).toLocaleTimeString(lang) : ''),
    el('button', { class: 'btn', type: 'button', onclick: () => load(false) }, t('refresh')),
    el('button', {
      class: 'btn', type: 'button', lang: lang === 'en' ? 'th' : 'en',
      onclick: () => { lang = lang === 'en' ? 'th' : 'en'; localStorage.setItem('redguard.lang', lang); render(true); },
    }, t('lang')),
    el('button', {
      class: 'btn', type: 'button',
      onclick: async () => {
        try { await api('/logout', {}); } catch (e) { /* gone already */ }
        location.href = '/login';
      },
    }, t('logout')));
}

function tile(label, value, sub) {
  return el('div', { class: 'tile' },
    el('div', { class: 'label' }, label),
    el('div', { class: 'value' }, value),
    el('div', { class: 'sub' }, sub));
}

function tiles() {
  const bans = (data.jails || []).reduce((n, j) => n + (j.bans ? j.bans.length : 0), 0);
  const d = data.doctor || {};
  const doctorSub = [];
  if (d.high) doctorSub.push(badge('high'), ' ' + d.high + ' ');
  if (d.warn) doctorSub.push(badge('warn'), ' ' + d.warn + ' ');
  if (!d.high && !d.warn) doctorSub.push(badge('ok'));
  if (d.skipped) doctorSub.push(badge('skip'), ' ' + d.skipped);
  return el('section', { class: 'tiles', 'aria-label': 'summary' },
    tile(t('banned'), bans, t('bannedSub')),
    tile(t('webAttackers'), data.web && data.web.ok ? data.web.total : '–', data.web && data.web.ok ? t('webSub') : t('cantRead')),
    tile(t('sshAttackers'), data.ssh && data.ssh.ok ? data.ssh.total : '–', data.ssh && data.ssh.ok ? t('sshSub') : t('cantRead')),
    tile(t('hostCheck'), (d.high || 0) + (d.warn || 0), doctorSub));
}

function card(title, count, desc, ...body) {
  return el('section', { class: 'card' },
    el('h2', {}, title, count !== null && count !== undefined ? el('span', { class: 'count' }, '· ' + count) : null),
    desc ? el('p', { class: 'desc' }, desc) : null,
    body);
}

// Rows stack into labelled blocks on a phone (labels from data-label).
function table(head, rows) {
  for (const r of rows) {
    Array.from(r.children).forEach((td, i) => { if (head[i]) td.setAttribute('data-label', head[i]); });
  }
  return el('div', { class: 'tablewrap' }, el('table', { class: 'stack' },
    el('thead', {}, el('tr', {}, head.map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, rows)));
}

function banForm() {
  if (!canAct()) return null;
  const ip = el('input', { name: 'ip', required: true, placeholder: '203.0.113.9', spellcheck: 'false', autocomplete: 'off' });
  const reason = el('input', { name: 'reason', maxlength: '200', placeholder: t('reason') });
  const jail = el('select', { name: 'jail' }, session.jails.map((j) => el('option', { value: j }, j)));
  const form = el('form', {
    class: 'ban',
    onsubmit: async (e) => {
      e.preventDefault();
      if (await act('ban', ip.value.trim(), jail.value, reason.value)) { ip.value = ''; reason.value = ''; }
    },
  },
  el('label', {}, t('ip'), ip),
  el('label', {}, t('reason'), reason),
  el('label', {}, t('jail'), jail),
  el('button', { class: 'btn primary', type: 'submit' }, t('ban')));
  return card(t('banTitle'), null, t('banDesc'), form);
}

function bansCard() {
  const parts = [];
  for (const j of data.jails || []) {
    parts.push(el('h3', { class: 'desc' }, t('jail') + ': ', el('span', { class: 'mono' }, j.jail)));
    if (!j.ok) {
      parts.push(el('p', { class: 'error-line' }, t('jailError') + ': ' + j.error));
      continue;
    }
    if (!j.bans.length) {
      parts.push(el('p', { class: 'empty' }, t('noBans')));
      continue;
    }
    parts.push(table([t('ip'), t('reason'), t('since'), ''], j.bans.map((b) => el('tr', {},
      el('td', { class: 'ip' }, b.ip),
      el('td', {}, b.reason || el('span', { class: 'empty' }, t('notByRedguard'))),
      el('td', {}, when(b.since)),
      el('td', { class: 'act' }, canAct()
        ? el('button', { class: 'btn small', type: 'button', onclick: () => act('unban', b.ip, j.jail) }, t('unban'))
        : null)))));
  }
  const total = (data.jails || []).reduce((n, j) => n + (j.bans ? j.bans.length : 0), 0);
  return card(t('bannedTitle'), total, null, parts);
}

function banButton(ip, jail, reason, banned) {
  if (banned.has(ip)) return el('span', { class: 'badge done' }, el('span', { class: 'icon', 'aria-hidden': 'true' }, '✓'), t('isBanned'));
  if (!canAct()) return null;
  return el('button', { class: 'btn small danger', type: 'button', onclick: () => act('ban', ip, jail, reason) }, t('ban'));
}

function webCard() {
  const w = data.web || {};
  if (!w.ok) return card(t('webTitle'), null, null, el('p', { class: 'error-line' }, t('cantRead') + ': ' + (w.error || '')));
  const banned = bannedSet();
  const jail = session.jails[0];
  const rows = w.offenders.map((o) => el('tr', {},
    el('td', { class: 'ip' }, o.ip),
    el('td', { class: 'num' }, o.requests),
    el('td', {},
      o.webshell ? el('span', { class: 'badge shell' }, el('span', { class: 'icon', 'aria-hidden': 'true' }, '✕'), t('shellAlert')) : null,
      Object.entries(o.kinds || {}).map(([k, n]) => el('span', { class: 'kind' }, k + ' ' + n)),
      o.burst >= 50 ? el('span', { class: 'kind' }, 'burst ' + o.burst + '/10s') : null),
    el('td', {}, (o.shells || []).concat(o.samples || []).map((s) => el('span', { class: 'sample', title: s }, decoded(s)))),
    el('td', { class: 'act' }, banButton(o.ip, jail, 'web: ' + o.reason, banned))));
  return card(t('webTitle'), w.total, t('webDesc') + ' ' + w.log,
    rows.length ? table([t('ip'), t('requests'), t('what'), t('samples'), ''], rows) : el('p', { class: 'empty' }, t('noAttackers')),
    w.total > w.offenders.length ? el('p', { class: 'note' }, t('more', { n: w.total - w.offenders.length })) : null);
}

function sshCard() {
  const s = data.ssh || {};
  if (!s.ok) return card(t('sshTitle'), null, null, el('p', { class: 'error-line' }, t('cantRead') + ': ' + (s.error || '')));
  const banned = bannedSet();
  const jail = session.jails.includes('sshd') ? 'sshd' : session.jails[0];
  const rows = s.offenders.map((o) => el('tr', {},
    el('td', { class: 'ip' }, o.ip),
    el('td', { class: 'num' }, o.failures),
    el('td', {}, el('span', { class: 'sample' }, (o.users || []).join(', '))),
    el('td', { class: 'act' }, banButton(o.ip, jail, o.failures + ' failed SSH logins', banned))));
  return card(t('sshTitle'), s.total, t('sshDesc') + ' ' + s.log,
    rows.length ? table([t('ip'), t('failures'), t('users'), ''], rows) : el('p', { class: 'empty' }, t('noAttackers')),
    s.total > s.offenders.length ? el('p', { class: 'note' }, t('more', { n: s.total - s.offenders.length })) : null);
}

function doctorCard() {
  const d = data.doctor || { checks: [] };
  const order = { high: 0, warn: 1, skip: 2, ok: 3 };
  const checks = d.checks.slice().sort((a, b) => order[a.level] - order[b.level]);
  return card(t('doctorTitle'), null, t('doctorDesc') + ' ' + t('checkedAgo', { ago: ago(d.time) }),
    el('ul', { class: 'checks' }, checks.map((c) => el('li', {},
      el('span', {}, badge(c.level)),
      el('span', { class: 'area' }, c.area),
      el('span', {}, c.message, c.fix ? el('span', { class: 'fix' }, t('fix') + ': ' + c.fix) : null)))),
    el('p', { class: 'note' }, el('button', { class: 'btn small', type: 'button', onclick: () => load(true) }, t('rerun'))));
}

function fimCard() {
  const f = data.fim;
  if (!f) return null;
  if (!f.ok) return card(t('fimTitle'), null, t('fimDesc') + ' ' + f.baseline, el('p', { class: 'error-line' }, t('cantRead') + ': ' + (f.error || '')));
  const c = f.changes || {};
  const rows = [];
  for (const p of c.modified || []) rows.push(el('tr', {}, el('td', {}, el('span', { class: 'badge high' }, 'MODIFIED')), el('td', { class: 'mono' }, p)));
  for (const p of c.added || []) rows.push(el('tr', {}, el('td', {}, el('span', { class: 'badge high' }, 'ADDED')), el('td', { class: 'mono' }, p)));
  for (const p of c.removed || []) rows.push(el('tr', {}, el('td', {}, el('span', { class: 'badge warn' }, 'REMOVED')), el('td', { class: 'mono' }, p)));
  return card(t('fimTitle'), rows.length, t('fimDesc') + ' ' + f.baseline + ' · ' + t('checkedAgo', { ago: ago(f.time) }),
    rows.length ? table([t('status'), t('path')], rows) : el('p', { class: 'empty' }, t('fimClean', { n: f.recorded })));
}

function webshellCard() {
  const w = data.webshell;
  if (!w) return null;
  const rows = (w.findings || []).map((f) => el('tr', {},
    el('td', { class: 'mono' }, f.path),
    el('td', {}, (f.reasons || []).map((r) => el('span', { class: 'kind' }, r)))));
  return card(t('webshellTitle'), w.total, t('webshellDesc') + ' ' + (w.roots || []).join(', ') + ' · ' + t('checkedAgo', { ago: ago(w.time) }),
    rows.length ? table([t('path'), t('reasons')], rows) : el('p', { class: 'empty' }, t('webshellClean')));
}

function settingsCard() {
  if (!guardCfg) return null;
  const msg = el('span', { class: 'msg' });
  const strictCb = el('input', { type: 'checkbox' });
  strictCb.checked = !!guardCfg.strict_ai;
  const honeyCb = el('input', { type: 'checkbox' });
  honeyCb.checked = !!guardCfg.honey_prompts;
  const enforceCb = el('input', { type: 'checkbox' });
  enforceCb.checked = !!guardCfg.enforce;
  const hpIn = el('input', { type: 'text', value: (guardCfg.honeypot_paths || []).join(', '), placeholder: '/admin-backup, /.env.bak' });
  const btn = el('button', { type: 'submit', class: 'btn' }, t('saveSettings'));
  if (!guardCfg.writable) {
    strictCb.disabled = true;
    honeyCb.disabled = true;
    enforceCb.disabled = true;
    hpIn.disabled = true;
    btn.disabled = true;
  }
  const form = el('form', {
    class: 'settings',
    onsubmit: async (ev) => {
      ev.preventDefault();
      btn.disabled = true;
      msg.textContent = '';
      msg.className = 'msg';
      const paths = hpIn.value.split(',').map((s) => s.trim()).filter(Boolean);
      try {
        guardCfg = await api('/api/config', {
          method: 'POST',
          body: JSON.stringify({
            strict_ai: strictCb.checked,
            honey_prompts: honeyCb.checked,
            enforce: enforceCb.checked,
            honeypot_paths: paths,
          }),
        });
        msg.textContent = t('settingsSaved');
        msg.className = 'msg ok';
        await load(true);
      } catch (err) {
        msg.textContent = err.message;
        msg.className = 'msg err';
      } finally {
        btn.disabled = !guardCfg.writable;
      }
    },
  },
  el('div', { class: 'checks' },
    el('label', { class: 'chk' }, strictCb, t('strictAi')),
    el('label', { class: 'chk' }, honeyCb, t('honeyPrompts')),
    el('label', { class: 'chk' }, enforceCb, t('enforceMode'))),
  el('div', { class: 'fields' },
    el('label', { class: 'wide' }, el('span', {}, t('honeypotPaths')), hpIn),
    btn),
  msg);
  return card(t('settingsTitle'), null, t('settingsDesc'), form);
}

function actionsCard() {
  const rows = (data.actions || []).map((a) => el('tr', {},
    el('td', {}, when(a.ts)),
    el('td', {}, a.action),
    el('td', { class: 'ip' }, a.target),
    el('td', {}, a.reason),
    el('td', {}, a.ok
      ? el('span', { class: 'badge done' }, el('span', { class: 'icon', 'aria-hidden': 'true' }, '✓'), t('done'))
      : el('span', { class: 'badge failed', title: a.error || '' }, el('span', { class: 'icon', 'aria-hidden': 'true' }, '✕'), t('failed'))),
    el('td', {}, el('code', {}, a.undo || ''))));
  return card(t('actionsTitle'), null, t('actionsDesc'),
    rows.length ? table([t('time'), t('action'), t('target'), t('reason'), t('result'), t('undo')], rows) : el('p', { class: 'empty' }, t('none')));
}

function render(force) {
  document.documentElement.lang = lang;
  const app = document.getElementById('app');
  const a = document.activeElement;
  // Don't wipe what is being typed: a poll renders again later.
  if (!force && a && (a.tagName === 'INPUT' || a.tagName === 'SELECT') && (a.closest('form.ban') || a.closest('form.settings'))) return;
  app.replaceChildren(
    topBar(),
    el('main', { class: 'dash' },
      session && session.read_only ? el('div', { class: 'banner' }, t('readOnly')) : null,
      data ? [
        tiles(),
        banForm(),
        el('div', { class: 'grid2' }, webCard(), sshCard()),
        el('div', { class: 'grid2' }, bansCard(), doctorCard()),
        (data.fim || data.webshell) ? el('div', { class: 'grid2' }, fimCard(), webshellCard()) : null,
        settingsCard(),
        actionsCard(),
      ] : el('p', { class: 'loading' }, t('loading'))));
}

async function start() {
  render();
  try {
    session = await api('/api/session');
  } catch (e) {
    return;
  }
  await load(false);
  setInterval(() => { if (!document.hidden) load(false); }, 15000);
}

document.addEventListener('DOMContentLoaded', start);
