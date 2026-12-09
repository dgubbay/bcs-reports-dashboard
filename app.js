// BCS Reports Dashboard — "clusters" view (design: BCS Command Center — clusters, Dec 2026)
//   * one cluster per department; hover to expand, click the core to pin, click a report to open it
//   * Live pulse tiles come from the build (window.HUB_MANIFEST.stats): HubSpot, Weekly Cash Report,
//     Outbound Board. A tile without a source says "No feed yet"; nothing is a sample value.
// Data comes from the encrypted Reports Hub feed in ./data/ (StatiCrypt). This page decrypts it in
// the browser with the same password and never stores report content anywhere.

// ----------------------------------------------------------------------------
// config
// ----------------------------------------------------------------------------
const HUB_BASE = new URL(document.documentElement.dataset.hub || './data/', location.href).href;
const LS_PASS = 'staticrypt_passphrase';      // shared with the hub's "remember me"
const LS_EXP = 'staticrypt_expiration';
const REMEMBER_DAYS = 30;
const REFRESH_MS = 5 * 60 * 1000;

const OUTBOUND_BOARD_URL = 'https://dgubbay.github.io/bcs-outbound-board/';
const OUTBOUND_PANELS = [
  { key: 'board', title: 'This week' }, { key: '30d', title: '30 days' }, { key: 'leads', title: 'Leads' },
  { key: 'outbound', title: 'Outbound meetings' }, { key: 'newdeals', title: 'New opportunities' },
  { key: 'wins', title: 'Closed won' }, { key: 'quota', title: 'Quota' },
  { key: 'thisq', title: 'Q4 pipeline' }, { key: 'nextq', title: 'Q1 pipeline' },
];
// Cluster order and colors follow the design.
const META = {
  finance: { name: 'Finance', color: '#FFB020' },
  sales: { name: 'Sales', color: '#FF6B5E' },
  marketing: { name: 'Marketing', color: '#B07CFF' },
  outbound: { name: 'Outbound', color: '#22C7E8' },
  castle: { name: 'Command Center', color: '#FF4FA3' },
  projects: { name: 'Department Projects', color: '#7C96FF' },
  implementations: { name: 'Implementations', color: '#4DB8FF' },
  support: { name: 'Support', color: '#34E0A1' },
  cs: { name: 'Customer Success', color: '#EE5BF5' },
  assistant: { name: 'Personal Assistant', color: '#D5D8FF' },
  hr: { name: 'HR', color: '#B6F23C' },
  product: { name: 'Product', color: '#FF9F43' },
};
const ORDER = Object.keys(META);
const FALLBACK_COLORS = ['#5b8def', '#d98a2b', '#3fae8f', '#c05ad6', '#d65a7a', '#7fa33a'];
const NOTE_COLOR = { up: '#7CE7B5', down: '#FFB38A', flat: '#B9B7D3' };

const $ = (id) => document.getElementById(id);
const els = {
  app: $('app'), status: $('feed-status'), btnRefresh: $('btn-refresh'), btnLock: $('btn-lock'),
  heroDate: $('hero-date'), heroSub: $('hero-sub'), pulseTag: $('pulse-tag'), tiles: $('tiles'),
  clusters: $('clusters'), centerTop: $('center-top'), toast: $('toast'),
  focus: $('focus'), focusFrame: $('focus-frame'), focusBack: $('focus-back'), focusTitle: $('focus-title'),
  focusPrev: $('focus-prev'), focusNext: $('focus-next'), focusPos: $('focus-pos'), focusOpen: $('focus-open'),
  gate: $('gate'), gateForm: $('gate-form'), gatePass: $('gate-pass'), gateRemember: $('gate-remember'),
  gateSubmit: $('gate-submit'), gateErr: $('gate-err'), loading: $('loading'),
};
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)').matches;

// feed: fetch + decrypt (StatiCrypt-compatible: PBKDF2 -> HMAC-SHA256 check -> AES-CBC)
// ----------------------------------------------------------------------------
const enc = new TextEncoder();
const dec = new TextDecoder();
const hexToBytes = (hex) => {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
};
const bytesToHex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');

async function pbkdf2(password, salt, iterations, hash) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash, iterations, salt: enc.encode(salt) }, key, 256);
  return bytesToHex(bits);
}
async function hashPassword(password, salt) {
  let h = await pbkdf2(password, salt, 1000, 'SHA-1');
  h = await pbkdf2(h, salt, 14000, 'SHA-256');
  return pbkdf2(h, salt, 585000, 'SHA-256');
}
/** Returns the decrypted text, or null when the key does not match. */
async function decode(signedMsg, hashedHex) {
  const hmac = signedMsg.slice(0, 64);
  const msg = signedMsg.slice(64);
  let keyBytes;
  try { keyBytes = hexToBytes(hashedHex); } catch (_) { return null; }
  if (keyBytes.length !== 32) return null;
  const signKey = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = bytesToHex(await crypto.subtle.sign('HMAC', signKey, enc.encode(msg)));
  if (sig !== hmac) return null;
  const aesKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-CBC', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt({ name: 'AES-CBC', iv: hexToBytes(msg.slice(0, 32)) }, aesKey, hexToBytes(msg.slice(32)));
  return dec.decode(plain);
}

function extractCipher(page) {
  const m = page.match(/"staticryptEncryptedMsgUniqueVariableName"\s*:\s*"([0-9a-f]+)"/);
  const s = page.match(/"staticryptSaltUniqueVariableName"\s*:\s*"([0-9a-f]+)"/);
  if (!m || !s) throw new Error('feed-format');
  return { msg: m[1], salt: s[1] };
}
function parseManifest(html) {
  const k = html.indexOf('window.HUB_MANIFEST');
  const start = k < 0 ? -1 : html.indexOf('{', k);
  if (start < 0) throw new Error('feed-format');
  let depth = 0, inStr = false, esc = false;
  for (let i = start; i < html.length; i++) {
    const c = html[i];
    if (inStr) {
      if (esc) esc = false; else if (c === '\\') esc = true; else if (c === '"') inStr = false;
    } else if (c === '"') inStr = true;
    else if (c === '{') depth++;
    else if (c === '}' && --depth === 0) return JSON.parse(html.slice(start, i + 1));
  }
  throw new Error('feed-format');
}
async function fetchText(url) {
  const res = await fetch(url, { cache: 'no-store' });
  if (!res.ok) throw new Error('http-' + res.status);
  return res.text();
}


let hashed = null;          // hex key derived from the password
let hubCipher = null;       // { msg, salt } of the hub index
const reportHtml = new Map();   // href -> Promise<string>

function readRemembered() {
  try {
    const exp = localStorage.getItem(LS_EXP);
    if (exp && Date.now() > parseInt(exp, 10)) return null;
    return localStorage.getItem(LS_PASS);
  } catch (_) { return null; }
}
function remember(h) {
  try {
    localStorage.setItem(LS_PASS, h);
    localStorage.setItem(LS_EXP, String(Date.now() + REMEMBER_DAYS * 864e5));
  } catch (_) {}
}
/** Fetches the hub index and returns the manifest, or throws Error('locked'). */
async function loadManifest() {
  hubCipher = extractCipher(await fetchText(HUB_BASE + 'index.html'));
  if (!hashed) throw new Error('locked');
  const html = await decode(hubCipher.msg, hashed);
  if (html == null) throw new Error('locked');
  return parseManifest(html);
}
function loadReportHtml(report) {
  if (!reportHtml.has(report.href)) {
    const p = (async () => {
      const { msg } = extractCipher(await fetchText(new URL(report.href, HUB_BASE).href));
      const html = await decode(msg, hashed);
      if (html == null) throw new Error('locked');
      return html;
    })();
    p.catch(() => reportHtml.delete(report.href));
    reportHtml.set(report.href, p);
  }
  return reportHtml.get(report.href);
}
/** Adds a <base> so relative links resolve against the hub and open in a new tab. */
function prepareHtml(html, report) {
  const base = `<base href="${new URL(report.href, HUB_BASE).href}" target="_blank">`;
  if (/<head[^>]*>/i.test(html)) return html.replace(/<head[^>]*>/i, (m) => m + base);
  return base + html;
}

// ----------------------------------------------------------------------------
// data model
// ----------------------------------------------------------------------------
const pad2 = (n) => String(n).padStart(2, '0');
const localIso = (d = new Date()) => `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
const parseDate = (iso) => {
  const [y, m, d] = String(iso || '').split('-').map(Number);
  return y ? new Date(y, (m || 1) - 1, d || 1) : null;
};
const fmtShort = (iso) => { const d = parseDate(iso); return d ? d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) : ''; };
const fmtLong = (iso) => { const d = parseDate(iso); return d ? d.toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' }) : ''; };
function fmtStamp(s) {
  const d = s ? new Date(s) : null;
  if (!d || isNaN(d)) return '';
  return d.toLocaleString('en-US', { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
}
const byNewest = (a, b) => (b.date || '').localeCompare(a.date || '') || (a.title || '').localeCompare(b.title || '');
const isAssistantReport = (r) => /personal\s*assistant/i.test(r.bot || '');
const isAssistantLand = (land) => /^(assistant|emails|personal[-_ ]?assistant|digests?)$/i.test(land.id || '');
const isOneOnOnePrep = (r) => /1\s*:\s*1\s*prep|one[- ]on[- ]one\s*prep/i.test(r.title || '');
function groupPreps(list) {
  const preps = list.filter(isOneOnOnePrep);
  return preps.length ? [...list.filter((r) => !isOneOnOnePrep(r)), ...preps] : list;
}

let clusters = [];
let center = null;   // Meeting Prep centerpiece (from the encrypted feed), or null
let stats = { tiles: [], clusters: {} };
let manifestStamp = '';
let feedGeneratedAt = '';
let today = localIso();

function buildClusters(manifest) {
  today = localIso();
  const lands = manifest.lands || [];
  const map = new Map();
  let fb = 0;
  const get = (id, name) => {
    if (!map.has(id)) {
      const meta = META[id] || { name: String(name || id).replace(/\s+Land$/i, ''), color: FALLBACK_COLORS[fb++ % FALLBACK_COLORS.length] };
      map.set(id, { id, name: meta.name, color: meta.color, reports: [] });
    }
    return map.get(id);
  };
  for (const land of lands) {
    for (const r of land.reports || []) {
      const id = isAssistantLand(land) || isAssistantReport(r) ? 'assistant' : land.id;
      get(id, land.name).reports.push({ ...r, isNew: r.date === today });
    }
    if (!isAssistantLand(land)) get(land.id, land.name);
  }
  // Outbound: the public outbound TV board, one live screen per slide.
  const ob = get('outbound');
  ob.live = true;
  ob.reports = OUTBOUND_PANELS.map((p) => ({ title: p.title, href: `${OUTBOUND_BOARD_URL}#${p.key}`, bot: 'Outbound Board', live: true }));

  const sc = (manifest.stats && manifest.stats.clusters) || {};
  const out = [];
  for (const d of map.values()) {
    d.reports = d.live ? d.reports : groupPreps(d.reports.sort(byNewest));
    d.n = d.reports.length;
    d.fresh = d.reports.filter((r) => r.isNew).length;
    d.unit = d.live ? 'live screens' : d.id === 'assistant' ? (d.n === 1 ? 'digest' : 'digests') : (d.n === 1 ? 'report' : 'reports');
    const s = sc[d.id];
    d.stats = (s && s.stats) || [];
    d.head = (s && s.head) || [String(d.n), d.unit];
    // Show a cluster only when it has reports or a live stat feed (no empty placeholders).
    if (d.n || d.stats.length) out.push(d);
  }
  out.sort((a, b) => {
    const ia = ORDER.indexOf(a.id), ib = ORDER.indexOf(b.id);
    return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.name.localeCompare(b.name);
  });
  return out;
}
const reportCount = () => clusters.filter((d) => !d.live).reduce((n, d) => n + d.n, 0) + (center ? 1 : 0);
const newCount = () => clusters.filter((d) => !d.live).reduce((n, d) => n + d.fresh, 0) + (center && center.date === today ? 1 : 0);

// ----------------------------------------------------------------------------
// header + live pulse
// ----------------------------------------------------------------------------
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}
function renderHeader() {
  const total = reportCount();
  const stamp = fmtStamp(feedGeneratedAt);
  els.status.textContent = `${total} report${total === 1 ? '' : 's'}${stamp ? ` · feed updated ${stamp}` : ''}`;
  const ageH = feedGeneratedAt ? (Date.now() - new Date(feedGeneratedAt)) / 36e5 : 999;
  els.status.previousElementSibling.classList.toggle('warn', ageH > 72);
  const now = new Date();
  els.heroDate.textContent = '';
  els.heroDate.append(`${now.toLocaleDateString('en-US', { weekday: 'long' })}, `,
    el('span', '', now.toLocaleDateString('en-US', { month: 'long', day: 'numeric' })));
  const n = newCount();
  els.heroSub.textContent = `${total} report${total === 1 ? '' : 's'} across ${clusters.length} cluster${clusters.length === 1 ? '' : 's'}${center ? ' + Meeting Prep' : ''} · ${n} new today`;
}

function sparkPoints(vals) {
  const mn = Math.min(...vals), mx = Math.max(...vals);
  return vals.map((v, i) => `${Math.round(i * 1200 / (vals.length - 1)) / 10},${Math.round((26 - (v - mn) / ((mx - mn) || 1) * 24) * 10) / 10}`).join(' ');
}
function colorOf(id) {
  const d = clusters.find((c) => c.id === id);
  return d ? d.color : (META[id] || {}).color || '#B9B7D3';
}
function renderTiles() {
  const tiles = stats.tiles || [];
  els.tiles.textContent = '';
  const live = tiles.filter((t) => t.live).length;
  const stale = tiles.some((t) => t.live && t.stale);
  els.pulseTag.textContent = tiles.length
    ? `${live} live · ${tiles.length - live} no feed yet · built ${fmtStamp(stats.builtAt)}${stale ? ' · some HubSpot values are stale' : ''}`
    : 'No stat feed wired yet';
  for (const t of tiles) {
    const color = colorOf(t.cluster);
    const b = el('button', 'tile' + (t.live ? '' : ' nofeed') + (t.stale ? ' stale' : ''));
    b.type = 'button';
    b.title = t.live ? `Source: ${t.source || ''}` : `${t.offNote || 'No feed yet'} — ${t.need || ''}`;
    b.setAttribute('aria-label', `${t.label} ${t.live ? t.value : (t.offNote || 'no feed yet')}. Show ${t.cluster} cluster`);
    const lab = el('span', 't-label'); const dot = el('i'); dot.style.background = color;
    lab.append(dot, el('span', '', t.label));
    const row = el('span', 't-row');
    row.append(el('span', 't-value', t.live ? t.value : '—'));
    const note = el('span', 't-note', t.live ? (t.note || '') : (t.offNote || 'No feed yet'));
    note.style.color = t.live ? NOTE_COLOR[t.trend] || NOTE_COLOR.flat : NOTE_COLOR.flat;
    row.append(note);
    b.append(lab, row);
    if (t.live && t.spark && t.spark.length > 1) {
      const svgNS = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(svgNS, 'svg');
      svg.setAttribute('viewBox', '0 0 120 28'); svg.setAttribute('preserveAspectRatio', 'none'); svg.setAttribute('aria-hidden', 'true');
      const pl = document.createElementNS(svgNS, 'polyline');
      pl.setAttribute('points', sparkPoints(t.spark)); pl.setAttribute('fill', 'none'); pl.setAttribute('stroke', color);
      pl.setAttribute('stroke-width', '1.6'); pl.setAttribute('stroke-linejoin', 'round'); pl.setAttribute('stroke-linecap', 'round');
      pl.setAttribute('vector-effect', 'non-scaling-stroke');
      svg.append(pl); b.append(svg);
    }
    b.append(el('span', 't-src', t.live ? (t.stale ? 'STALE · ' : '') + shortSource(t.source) : (t.needShort || shortNeed(t.need))));
    b.addEventListener('click', () => {
      if (clusters.some((c) => c.id === t.cluster)) { userInput(); peekClose(true); state.pin = t.cluster; state.hover = null; update(); }
    });
    els.tiles.append(b);
  }
}
const shortSource = (s) => String(s || '').replace(/ › BCS Rolling 12M \(Horizon: YTD\), via weekly-company-video data\/week\.json/, ' R12').replace(/ via MCP \(read-only\)| \(read-only\)/, '').replace(/ via MCP \(read-only\)/, '').replace(/ & Cash Position Tracker \(Finance Manager\)/, '').replace(/ \(public, this week\)/, '').split(' · ')[0];
const shortNeed = (s) => (/GA4|Google Analytics/.test(s || '') ? 'Needs a GA4 / traffic feed' : /Amex/.test(s || '') ? 'Needs a recurring Amex report' : 'No feed yet');

// ----------------------------------------------------------------------------
// layout: Meeting Prep at the center, clusters in a ring around it
// ----------------------------------------------------------------------------
const state = { hover: null, pin: null, demo: null, cols: 5 };
const rgba = (hex, a) => { const n = parseInt(hex.slice(1), 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; };
const px = (v) => `${Math.round(v * 10) / 10}px`;
const off = (v) => `${v < 0 ? '- ' : '+ '}${Math.round(Math.abs(v) * 10) / 10}px`;
const S = (node, styles) => { for (const k in styles) node.style[k] = styles[k]; };
let nodes = [];          // per cluster DOM refs
let centerNode = null;   // the Meeting Prep centerpiece
let placedMode = '';
let rowEls = [];         // ring mode: [{kind, el, nodes}]

// Expanded-cluster report tiles (Dec 8): compact 30px pills arranged on an orbit around the core,
// with dead space between them so brushing across a cluster doesn't hit one.
const TILE_H = 30, TILE_GAP = 10, ACTIVE_H = 400, ACTIVE_CORE = 128, ORBIT_DY = 14;
/** Expected width of the expanded cluster cell once its flex/grid transition settles. */
function activeWidth(d) {
  const mode = layoutMode();
  const W = els.clusters.clientWidth || 1200;
  if (mode === 'ring') {
    const r = rowEls.find((x) => x.nodes.some((N) => N.d.id === d.id));
    if (!r) return 600;
    const kids = r.el.children.length;
    const flex = 2.8 + (r.nodes.length - 1) + (r.el.querySelector('.cell.center') ? 3 : 0);
    return (W - 12 * (kids - 1)) * 2.8 / flex;
  }
  if (mode === 'tablet') return (W - 24) * 2.8 / 4.8;
  return W;
}
/** Evenly spaced tile positions (centres, relative to the orbit centre) on an ellipse around the core. */
function orbitPlan(count, W) {
  const ry = 128;                                        // top tile sits below the label + stats row
  const start = count === 1 ? 0 : count === 2 ? 0 : -90;
  const step = count === 2 ? 180 : 360 / Math.max(count, 1);
  for (let tw = Math.min(176, W * 0.32); tw >= 96; tw -= 4) {
    const rx = W / 2 - tw / 2 - 14;
    const pts = [];
    for (let i = 0; i < count; i++) {
      const a = (start + i * step) * Math.PI / 180;
      pts.push({ x: rx * Math.cos(a), y: ry * Math.sin(a) });
    }
    let okay = true;
    for (let i = 0; i < count && okay; i++) {
      // keep clear of the core
      const p = pts[i];
      const dx = Math.max(Math.abs(p.x) - tw / 2, 0), dy = Math.max(Math.abs(p.y) - TILE_H / 2, 0);
      if (Math.hypot(dx, dy) < ACTIVE_CORE / 2 + 12) okay = false;
      for (let j = i + 1; j < count && okay; j++) {
        const q = pts[j];
        if (Math.abs(p.x - q.x) < tw + TILE_GAP && Math.abs(p.y - q.y) < TILE_H + TILE_GAP) okay = false;
      }
    }
    if (okay) return { tw, rx, ry, pts };
  }
  const tw = 96, rx = W / 2 - tw / 2 - 14;
  return { tw, rx, ry, pts: Array.from({ length: count }, (_, i) => { const a = (start + i * step) * Math.PI / 180; return { x: rx * Math.cos(a), y: ry * Math.sin(a) }; }) };
}
function chipPlan(d) {
  let chipCount, moreN = 0;
  // Every report gets its own tile (up to 10, which the orbit fits at every cluster width);
  // only beyond that do the oldest fold into a "N more" chip.
  if (d.n <= 10) chipCount = d.n;
  else { const k = 9; moreN = d.n - k; chipCount = k + 1; }
  return { chipCount, moreN };
}
const layoutMode = () => { const w = window.innerWidth || 1440; return w < 720 ? 'phone' : (w < 1100 ? 'tablet' : 'ring'); };
const colsFor = () => ({ phone: 1, tablet: 3, ring: 5 })[layoutMode()];

/** Clockwise ring: top row (left to right), right side, bottom row (right to left), left side. */
function ringPlan(list) {
  const n = list.length;
  const sides = Math.min(2, n);
  const rest = n - sides;
  const top = Math.ceil(rest / 2), bottom = rest - top;
  const topRow = list.slice(0, top);
  const right = sides > 0 ? list[top] : null;
  const bottomRow = list.slice(top + 1, top + 1 + bottom).reverse();
  const left = sides > 1 ? list[top + 1 + bottom] : null;
  return { topRow, right, bottomRow, left };
}

function placeCells() {
  const mode = layoutMode();
  placedMode = mode;
  els.clusters.textContent = '';
  els.centerTop.textContent = '';
  rowEls = [];
  els.clusters.dataset.mode = mode;
  document.body.dataset.mode = mode;
  const cellOf = (N) => N.cell;
  if (mode === 'ring') {
    const plan = ringPlan(nodes);
    const mkRow = (kind, list) => { const r = el('div', 'row ' + kind); list.forEach((N) => r.append(cellOf(N))); els.clusters.append(r); rowEls.push({ kind, el: r, nodes: list }); return r; };
    if (plan.topRow.length) mkRow('top', plan.topRow);
    const mid = el('div', 'row mid');
    if (plan.left) mid.append(plan.left.cell);
    if (centerNode) mid.append(centerNode.cell);
    if (plan.right) mid.append(plan.right.cell);
    els.clusters.append(mid);
    rowEls.push({ kind: 'mid', el: mid, nodes: [plan.left, plan.right].filter(Boolean) });
    if (plan.bottomRow.length) mkRow('bottom', plan.bottomRow);
  } else {
    if (centerNode && mode === 'phone') els.centerTop.append(centerNode.cell);   // phone: Meeting Prep sits at the very top
    else if (centerNode) els.clusters.append(centerNode.cell);
    nodes.forEach((N) => els.clusters.append(N.cell));
  }
}

function buildClusterDom() {
  peekClose(true);
  nodes = clusters.map((d, ci) => {
    const cell = el('div', 'cell');
    const inner = el('div', 'inner');
    const ring = el('div', 'ring'); ring.setAttribute('aria-hidden', 'true');
    const core = el('button', 'core'); core.type = 'button';
    const burst = el('span', 'burst'); burst.setAttribute('aria-hidden', 'true');
    const hn = el('span', 'hn', d.name); hn.style.color = d.color; if (d.name.length > 12) hn.classList.add('long'); if (d.name.split(/\s+/).some((w) => w.length > 11)) hn.classList.add('xlong');
    core.append(burst, hn, el('span', 'hv', d.head[0]), el('span', 'hl', d.head[1]));
    S(core, { borderColor: d.color, boxShadow: `0 0 0 6px ${rgba(d.color, 0.12)}, 0 0 44px ${rgba(d.color, 0.22)}` });
    burst.style.borderColor = d.color;
    core.querySelector('.hl').style.color = d.color;
    core.addEventListener('click', () => {
      userInput();
      if (state.pin === d.id) { state.pin = null; state.hover = null; cell.dataset.noRehover = '1'; } else { state.pin = d.id; state.hover = d.id; }
      update();
    });
    core.addEventListener('focus', () => { if (state.hover !== d.id) { state.hover = d.id; update(); } });
    cell.addEventListener('mouseenter', (e) => { if (!movedRecently(e)) return; if (state.hover !== d.id) { state.hover = d.id; update(); } });
    // pointer was parked here when the DOM appeared: the first real move inside counts as the hover
    cell.addEventListener('mouseleave', () => { delete cell.dataset.noRehover; });
    cell.addEventListener('mousemove', (e) => { if (state.hover === null && !peek.open && !cell.dataset.noRehover && movedRecently(e)) { state.hover = d.id; update(); } });
    const n = Math.min(d.n, 9);
    const { chipCount, moreN } = chipPlan(d);
    const moons = [];
    for (let j = 0; j < n; j++) {
      const k = Math.min(j, chipCount - 1);
      const isMore = moreN > 0 && k === chipCount - 1;
      const r = d.reports[k];
      const m = el('button', 'moon'); m.type = 'button';
      const title = isMore ? `+${moreN} more` : r.title;
      const date = isMore ? '' : (r.live ? 'Live' : fmtShort(r.date)) + (r.isNew ? ' · new' : '');
      m.append(el('span', 'mt', title), el('span', 'md', date));
      m.title = isMore ? `${moreN} more ${d.unit}` : [title, date].filter(Boolean).join(' · ');
      m.setAttribute('aria-label', isMore ? `Open the other ${moreN} ${d.unit}` : `Preview report: ${title}`);
      if (isMore) {
        m.addEventListener('click', (e) => { e.stopPropagation(); userInput(); peekClose(true); openFocus(d, chipCount - 1); });
      } else {
        // Hover (after a short intent delay) expands the report front and center; click pins it.
        m.addEventListener('mouseenter', (e) => { if (!movedRecently(e)) return; peekSource(m, true); peekSchedule(m, d, k, PEEK_INTENT_MS); });
        m.addEventListener('mousemove', (e) => { if (!peek.srcs.has(m) && !peek.open && movedRecently(e)) { peekSource(m, true); peekSchedule(m, d, k, PEEK_INTENT_MS); } });
        m.addEventListener('mouseleave', () => peekSource(m, false));
        m.addEventListener('focus', () => { userInput(); peekSchedule(m, d, k, PEEK_INTENT_MS); });
        m.addEventListener('click', (e) => { e.stopPropagation(); userInput(); peekClick(m, d, k); });
      }
      moons.push({ node: m, j, k, isChip: j < chipCount, isNew: !!(r && r.isNew) && !isMore });
      inner.append(m);
    }
    const label = el('div', 'label');
    label.append(el('b', '', d.name), el('span', '', d.n ? `${d.n} ${d.unit}${d.fresh ? ` · ${d.fresh} new` : ''}` : 'live stats · no reports yet'));
    const cs = el('div', 'cstats');
    if (d.stats.length) {
      for (const s of d.stats) {
        const w = el('div');
        const note = el('span', 'sn', s[2]); note.style.color = NOTE_COLOR[s[3]] || NOTE_COLOR.flat;
        w.append(el('span', 'sl', s[0]), el('span', 'sv', s[1]), note);
        cs.append(w);
      }
    } else cs.append(el('span', 'none', 'No stat feed wired yet'));
    let empty = null;
    if (!d.n) { empty = el('div', 'label empty'); empty.append(el('span', '', 'No recurring reports yet')); inner.append(empty); }
    inner.prepend(ring); inner.append(core, label, cs);
    cell.append(inner);
    cell.dataset.cluster = d.id;
    return { d, ci, cell, inner, ring, core, burst, moons, label, cs, empty, n };
  });
  centerNode = buildCenter();
  placeCells();
  els.clusters.onmouseleave = () => { if (peek.open) return; if (state.hover) { state.hover = null; update(); } };
}

// ----------------------------------------------------------------------------
// the centerpiece: Meeting Prep
// ----------------------------------------------------------------------------
const CENTER_COLOR = '#FF8AD8';
function centerLabelDate(iso) {
  const d = parseDate(iso);
  return d ? d.toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric' }) : '';
}
function buildCenter() {
  const c = center;
  const cell = el('div', 'cell center');
  cell.dataset.cluster = 'center';
  cell.tabIndex = 0;
  cell.setAttribute('role', 'button');
  const inner = el('div', 'inner');
  const ring = el('div', 'ring'); ring.setAttribute('aria-hidden', 'true');
  const core = el('div', 'ccore');
  const t = (c && c.teaser) || {};
  const count = c ? (t.meetingCount != null ? t.meetingCount : '·') : '—';
  core.append(el('span', 'hv', String(count)), el('span', 'hl', c ? (count === 1 ? 'meeting' : 'meetings') : 'no prep yet'));
  const body = el('div', 'cbody');
  body.append(el('div', 'eyebrow', 'MEETING PREP'));
  if (!c) {
    body.append(el('div', 'cdate', 'No meeting prep yet'),
      el('p', 'cteaser muted', 'The Personal Assistant posts the brief on weekday mornings. It will appear here automatically.'));
    cell.setAttribute('aria-label', 'Meeting Prep: none available yet');
  } else {
    const isToday = c.date === today;
    const head = el('div', 'cdate', centerLabelDate(c.date));
    const badge = el('span', 'cbadge' + (isToday ? ' today' : ' old'), isToday ? 'Today' : `Latest available · ${fmtShort(c.date)}`);
    const hr = el('div', 'chead'); hr.append(head, badge);
    body.append(hr);
    const line = [t.headline && !/^\d+ /.test(t.headline) ? t.headline : '', (t.chips || []).filter((x) => /meeting|external|internal/i.test(x)).join(' · ')].filter(Boolean).join(' — ');
    if (line) body.append(el('p', 'cteaser', line));
    if (t.meetings && t.meetings.length) {
      const ul = el('ul', 'cmeet');
      for (const m of t.meetings.slice(0, 4)) {
        const li = el('li'); li.append(el('time', '', m.time || ''), el('span', '', m.title));
        ul.append(li);
      }
      if (t.meetings.length > 4) ul.append(el('li', 'more', `+${t.meetings.length - 4} more`));
      body.append(ul);
    }
    body.append(el('div', 'chint', 'Hover to read · click to pin'));
    cell.setAttribute('aria-label', `Meeting Prep for ${centerLabelDate(c.date)}${isToday ? '' : ' (latest available)'}. Open preview`);
  }
  S(cell, { borderColor: rgba(CENTER_COLOR, 0.35), background: 'rgba(255,255,255,0.04)' });
  inner.append(ring, core, body);
  cell.append(inner);
  if (c) {
    const rep = { title: c.title, href: c.href, date: c.date, bot: c.bot };
    const pseudo = { id: 'center', name: 'Meeting Prep', color: CENTER_COLOR, reports: [rep], unit: 'report' };
    cell.addEventListener('mouseenter', (e) => { if (!movedRecently(e)) return; peekSource(cell, true); peekSchedule(cell, pseudo, 0, PEEK_CENTER_MS); });
    cell.addEventListener('mousemove', (e) => { if (!peek.srcs.has(cell) && !peek.open && movedRecently(e)) { peekSource(cell, true); peekSchedule(cell, pseudo, 0, PEEK_CENTER_MS); } });
    cell.addEventListener('mouseleave', () => peekSource(cell, false));
    cell.addEventListener('focus', () => { userInput(); peekSchedule(cell, pseudo, 0, PEEK_CENTER_MS); });
    cell.addEventListener('click', () => { userInput(); peekClick(cell, pseudo, 0); });
    cell.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); peekClick(cell, pseudo, 0); } });
  }
  return { cell, inner, ring, core };
}

// ----------------------------------------------------------------------------
// layout update (hover / pin expansion)
// ----------------------------------------------------------------------------
function update() {
  const mode = layoutMode();
  if (mode !== placedMode) { state.cols = colsFor(); placeCells(); }
  const cols = state.cols = colsFor();
  const active = state.hover || state.pin || state.demo || null;
  const activeIdx = clusters.findIndex((d) => d.id === active);
  const anyActive = activeIdx >= 0;
  const hasCenter = !!centerNode;
  els.centerTop.style.height = mode === 'phone' && hasCenter ? '236px' : '';

  if (mode === 'ring') {
    // Each ring row is its own flex row, so an expanding cluster only borrows width from its
    // row neighbours (including the center) and can never overlap anything.
    const REST = { top: 300, mid: 340, bottom: 300 };
    const SQUEEZED = { top: 200, mid: 230, bottom: 200 };
    const heights = rowEls.map((r) => {
      const hasActive = r.nodes.some((N) => N.d.id === active);
      return anyActive ? (hasActive ? 400 : SQUEEZED[r.kind]) : REST[r.kind];
    });
    els.clusters.style.gridTemplateColumns = '1fr';
    els.clusters.style.gridTemplateRows = heights.map(px).join(' ');
    for (const r of rowEls) {
      for (const N of r.nodes) N.cell.style.flex = N.d.id === active ? '2.8 1 0' : '1 1 0';
      const c = r.el.querySelector('.cell.center');
      if (c) c.style.flex = '3 1 0';
    }
  } else {
    const rowsN = Math.ceil(clusters.length / cols);
    const colParts = [], rowParts = [];
    const aCol = anyActive ? activeIdx % cols : -1, aRow = anyActive ? Math.floor(activeIdx / cols) : -1;
    for (let c = 0; c < cols; c++) colParts.push(c === aCol ? '2.8fr' : '1fr');
    if (hasCenter && mode === 'tablet') rowParts.push('270px');
    const restH = cols === 1 ? 240 : 300;
    const aH = anyActive && mode === 'phone' ? Math.max(400, 150 + chipPlan(clusters[activeIdx]).chipCount * (TILE_H + TILE_GAP)) : 400;   // phone list grows with its tiles
    for (let r = 0; r < rowsN; r++) rowParts.push(aRow < 0 ? `${restH}px` : (r === aRow ? px(aH) : `${restH}px`));
    els.clusters.style.gridTemplateColumns = colParts.join(' ');
    els.clusters.style.gridTemplateRows = rowParts.join(' ');
    if (hasCenter && mode === 'tablet') centerNode.cell.style.gridColumn = '1 / -1';
    if (hasCenter && mode === 'phone') { els.centerTop.style.height = '236px'; centerNode.cell.style.height = '100%'; }
  }

  for (const N of nodes) {
    const { d, ci } = N;
    const isA = active === d.id;
    const dim = !!active && !isA;
    const n = N.n;
    const D0 = 108 + 3 * n;
    const size = isA ? (mode === 'phone' ? 104 : ACTIVE_CORE) : D0;
    const r = D0 / 2 + (dim ? 7 : 18);
    const { chipCount } = chipPlan(d);
    const phoneList = mode === 'phone';
    const orbit = isA && !phoneList ? orbitPlan(chipCount, activeWidth(d)) : null;
    N.cell.classList.toggle('active', isA);
    S(N.cell, { borderColor: isA ? rgba(d.color, 0.5) : 'rgba(255,255,255,0)', background: isA ? 'rgba(255,255,255,0.04)' : 'rgba(255,255,255,0)', opacity: dim ? 0.45 : 1 });
    N.inner.style.transform = `scale(${dim && mode === 'ring' ? 0.8 : 1})`;
    if (orbit) S(N.ring, { left: `calc(50% - ${px(orbit.rx)})`, top: `calc(50% ${off(ORBIT_DY - orbit.ry)})`, width: px(2 * orbit.rx), height: px(2 * orbit.ry), opacity: 0.55, animation: 'none', transform: 'none' });
    else S(N.ring, { left: `calc(50% - ${px(r)})`, top: `calc(50% - ${px(22 + r)})`, width: px(2 * r), height: px(2 * r), opacity: isA ? 0 : 1, animation: '' });
    S(N.core, {
      width: px(size), height: px(size),
      left: isA ? (mode === 'phone' ? '20px' : `calc(50% - ${px(size / 2)})`) : `calc(50% - ${px(size / 2)})`,
      top: isA ? (mode === 'phone' ? 'calc(50% - 70px)' : `calc(50% ${off(ORBIT_DY - size / 2)})`) : `calc(50% - ${px(22 + size / 2)})`,
      boxShadow: `0 0 0 6px ${rgba(d.color, 0.12)}, 0 0 44px ${rgba(d.color, isA ? 0.4 : 0.22)}`,
      animation: (isA || dim) ? 'none' : `cc-breathe 5s ease-in-out -${ci * 0.6}s infinite`,
    });
    N.core.setAttribute('aria-label', `${d.name}, ${d.n} ${d.unit}. ${isA ? 'Collapse' : 'Expand'} cluster`);
    N.core.setAttribute('aria-expanded', String(isA));
    N.burst.style.animation = isA ? 'cc-burst 0.9s ease-out 0.1s 1 both' : 'none';
    for (const m of N.moons) {
      const { j, k, isChip, isNew } = m;
      let st;
      if (isA) {
        let pos;
        if (orbit) {
          const p = orbit.pts[k] || { x: 0, y: 0 };
          pos = { left: `calc(50% ${off(p.x - orbit.tw / 2)})`, top: `calc(50% ${off(ORBIT_DY + p.y - TILE_H / 2)})`, width: px(orbit.tw) };
        } else {   // phone: compact list beside the core
          const y = (k - (chipCount - 1) / 2) * (TILE_H + TILE_GAP);
          pos = { left: '140px', top: `calc(50% ${off(y - TILE_H / 2)})`, width: 'calc(100% - 156px)' };
        }
        st = { ...pos, height: px(TILE_H),
          padding: '0 10px', borderRadius: '9px', borderColor: isNew ? d.color : 'rgba(255,255,255,0.16)', background: 'rgba(21,19,46,0.92)',
          opacity: isChip ? 1 : 0, pointerEvents: isChip ? 'auto' : 'none', animation: 'none', transitionDelay: `${Math.round(k * 4) / 100}s` };
        m.node.tabIndex = isChip ? 0 : -1;
        m.node.querySelectorAll('span').forEach((s) => { s.style.opacity = 1; s.style.transitionDelay = `${Math.round((0.22 + k * 0.04) * 100) / 100}s`; });
      } else {
        const ang = (-90 + j * 360 / n) * Math.PI / 180;
        st = { left: `calc(50% ${off(r * Math.cos(ang) - 7)})`, top: `calc(50% ${off(-22 + r * Math.sin(ang) - 7)})`, width: '14px', height: '14px',
          padding: '0', borderRadius: '7px', borderColor: (j < d.fresh) ? d.color : rgba(d.color, 0.6), background: (j < d.fresh) ? d.color : 'rgba(0,0,0,0)',
          opacity: 1, pointerEvents: 'none', transitionDelay: `${Math.round((n - 1 - j) * 2.5) / 100}s`,
          animation: dim ? 'none' : `cc-bob-${'abc'.charAt(j % 3)} ${3.6 + (j % 4) * 0.5}s ease-in-out -${j * 0.7}s infinite` };
        m.node.tabIndex = -1;
        m.node.querySelectorAll('span').forEach((s) => { s.style.opacity = 0; s.style.transitionDelay = '0s'; });
      }
      S(m.node, st);
      m.node.querySelector('.md').style.color = isNew ? d.color : '#B9B7D3';
    }
    S(N.label, {
      left: isA ? '24px' : '50%', top: isA ? '18px' : `calc(50% ${off(-22 + D0 / 2 + 28)})`,
      transform: isA ? 'translateX(0%)' : 'translateX(-50%)', textAlign: isA ? 'left' : 'center',
    });
    N.label.classList.toggle('named-core', !isA && !phoneList);   // name lives inside the core when collapsed
    if (phoneList) S(N.cs, { left: '16px', right: 'auto', top: 'calc(50% + 46px)', width: '118px', flexDirection: 'column', gap: '6px', textAlign: 'left' });
    else S(N.cs, { left: 'auto', right: '18px', top: '16px', width: 'auto', flexDirection: 'row', gap: '18px', textAlign: 'right' });
    S(N.cs, { opacity: isA ? 1 : 0, transitionDelay: isA ? '0.18s' : '0s' });
    if (N.empty) S(N.empty, { left: '50%', transform: 'translateX(-50%)', top: `calc(50% ${off(ORBIT_DY + ACTIVE_CORE / 2 + 16)})`, opacity: isA ? 1 : 0, transitionDelay: isA ? '0.2s' : '0s' });
  }
  if (centerNode) {
    centerNode.cell.classList.toggle('squeezed', anyActive);
    S(centerNode.cell, { opacity: peek.open && peek.key === 'center:0' ? 1 : (anyActive ? 0.8 : 1) });
  }
  // If the cluster that owns the open (unpinned) preview collapsed, let the preview go too.
  if (peek.open && !peek.pinned && peek.clusterId !== 'center' && peek.clusterId !== active && !peek.overPanel) { peek.srcs.clear(); peekScheduleClose(); }
}

const lastMouse = { x: -1, y: -1 };
let lastMoveAt = 0;
addEventListener('pointermove', (e) => {
  if (e.pointerType === 'mouse' && e.clientX === lastMouse.x && e.clientY === lastMouse.y) return;   // synthetic move after a re-render
  lastMouse.x = e.clientX; lastMouse.y = e.clientY; lastMoveAt = Date.now();
}, { passive: true, capture: true });
// A hover counts only when the pointer actually moved just now (not when the DOM re-rendered under a parked mouse).
// Boundary events fire before pointermove, so a mouseenter at a new position also counts as a real move.
const movedRecently = (e) => Date.now() - lastMoveAt < 250 ||
  (!!e && lastMouse.x >= 0 && (e.clientX !== lastMouse.x || e.clientY !== lastMouse.y));
function measure() {
  if (layoutMode() !== placedMode || colsFor() !== state.cols) update();
}

// ----------------------------------------------------------------------------
// report preview ("peek"): one shared front-and-center panel for the center card and every
// cluster report. Hover (after an intent delay) opens it, leaving card + panel closes it
// (with a grace delay), click pins it, Esc / close button / click outside unpins.
// ----------------------------------------------------------------------------
const PEEK_INTENT_MS = 550;     // cluster reports: sweeping across a list must not trigger a panel (was 320)
const PEEK_CENTER_MS = 180;     // the centerpiece opens a little quicker
const PEEK_GRACE_MS = 280;      // time to travel from the card into the panel without closing
const peekEl = $('peek'), peekBackdrop = $('peek-backdrop'), peekFrame = $('peek-frame'), peekTitle = $('peek-title'),
  peekMeta = $('peek-meta'), peekPin = $('peek-pinned'), peekFull = $('peek-full'), peekNew = $('peek-newtab'), peekX = $('peek-close');
const peek = { open: false, pinned: false, key: null, d: null, idx: -1, clusterId: null, openT: 0, closeT: 0, overPanel: false, srcs: new Set(), srcEl: null, anim: null };

function peekSource(node, over) { if (over) peek.srcs.add(node); else { peek.srcs.delete(node); clearTimeout(peek.openT); peekScheduleClose(); } }
function peekScheduleClose() {
  if (!peek.open || peek.pinned) return;
  clearTimeout(peek.closeT);
  peek.closeT = setTimeout(() => { if (!peek.overPanel && peek.srcs.size === 0 && !peek.pinned) peekClose(); }, PEEK_GRACE_MS);
}
function peekSchedule(node, d, idx, delay) {
  clearTimeout(peek.closeT);
  const key = `${d.id}:${idx}`;
  if (peek.open && peek.key === key) return;
  if (peek.pinned) return;               // a pinned panel stays until it is dismissed
  clearTimeout(peek.openT);
  peek.openT = setTimeout(() => { if (peek.srcs.has(node) || document.activeElement === node) peekOpen(node, d, idx); }, delay);
}
function peekClick(node, d, idx) {
  const key = `${d.id}:${idx}`;
  clearTimeout(peek.openT);
  if (peek.open && peek.key === key) { if (peek.pinned) peekClose(); else peekSetPinned(true); return; }
  peekOpen(node, d, idx);
  peekSetPinned(true);
}
function peekSetPinned(p) {
  peek.pinned = p;
  peekEl.classList.toggle('pinned', p);
  peekBackdrop.classList.toggle('pinned', p);
  peekPin.hidden = !p;
}
function peekOpen(node, d, idx) {
  const report = d.reports[idx];
  if (!report) return;
  const wasOpen = peek.open;
  peek.open = true; peek.key = `${d.id}:${idx}`; peek.d = d; peek.idx = idx; peek.clusterId = d.id; peek.srcEl = node;
  clearTimeout(peek.closeT);
  peekEl.style.setProperty('--accent', d.color || CENTER_COLOR);
  peekEl.dataset.cluster = d.id;
  peekTitle.textContent = report.title || 'Report';
  const stale = d.id === 'center' && report.date !== today;
  peekMeta.textContent = [d.name, report.live ? 'Live' : fmtLong(report.date) + (stale ? ' · latest available, not today’s' : ''), report.bot].filter(Boolean).join(' · ');
  peekNew.href = report.live ? report.href : new URL(report.href, HUB_BASE).href;
  peekFrame.removeAttribute('src');
  const key = peek.key;
  if (report.live) { peekFrame.removeAttribute('srcdoc'); peekFrame.src = report.href; }
  else {
    peekFrame.srcdoc = '<body style="margin:0;background:#fff;font:15px system-ui;color:#667">&nbsp;Loading…</body>';
    loadReportHtml(report).then((html) => { if (peek.open && peek.key === key) peekFrame.srcdoc = prepareHtml(html, report); })
      .catch(() => { if (peek.open && peek.key === key) peekFrame.srcdoc = '<body style="margin:0;display:grid;place-items:center;height:100vh;font:16px system-ui;background:#0C0A22;color:#FFB38A">Could not load this report.</body>'; });
  }
  peekEl.hidden = false; peekBackdrop.hidden = false;
  document.body.classList.add('peeking');
  if (!wasOpen && !reducedMotion && peekEl.animate) {
    if (peek.anim) peek.anim.cancel();
    const r = node.getBoundingClientRect(), p = peekEl.getBoundingClientRect();
    const dx = r.left + r.width / 2 - (p.left + p.width / 2), dy = r.top + r.height / 2 - (p.top + p.height / 2);
    peek.anim = peekEl.animate([
      { opacity: 0, transform: `translate(${dx}px, ${dy}px) scale(${Math.max(0.15, r.width / p.width)}, ${Math.max(0.15, r.height / p.height)})` },
      { opacity: 1, transform: 'none' },
    ], { duration: 260, easing: 'cubic-bezier(0.2,0.8,0.2,1)' });
    peekBackdrop.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 220 });
  }
  if (d.id !== 'center' && state.hover !== d.id && !state.pin) { state.hover = d.id; update(); }
}
function peekClose(instant = false) {
  clearTimeout(peek.openT); clearTimeout(peek.closeT);
  if (!peek.open) return;
  peek.open = false; peek.pinned = false; peek.key = null; peek.overPanel = false; peek.srcs.clear();
  peekEl.classList.remove('pinned'); peekBackdrop.classList.remove('pinned'); peekPin.hidden = true;
  document.body.classList.remove('peeking');
  const done = () => { if (!peek.open) { peekEl.hidden = true; peekBackdrop.hidden = true; peekFrame.removeAttribute('src'); peekFrame.srcdoc = ''; } };
  if (!instant && !reducedMotion && peekEl.animate) {
    if (peek.anim) peek.anim.cancel();
    peek.anim = peekEl.animate([{ opacity: 1, transform: 'none' }, { opacity: 0, transform: 'scale(0.97)' }], { duration: 160, easing: 'ease-in' });
    peek.anim.onfinish = done; peek.anim.oncancel = done;
  } else done();
  // Re-sync the cluster hover with wherever the pointer actually is now.
  if (!state.pin) {
    const under = lastMouse.x >= 0 ? document.elementFromPoint(lastMouse.x, lastMouse.y) : null;
    const cell = under && under.closest && under.closest('.cell');
    const next = cell && cell.dataset.cluster !== 'center' ? cell.dataset.cluster : null;
    if (state.hover !== next) { state.hover = next; update(); }
  }
}
peekEl.addEventListener('mouseenter', () => { peek.overPanel = true; clearTimeout(peek.closeT); });
peekEl.addEventListener('mouseleave', () => { peek.overPanel = false; peekScheduleClose(); });
peekX.addEventListener('click', () => peekClose());
peekBackdrop.addEventListener('click', () => { if (peek.pinned) peekClose(); });
peekFull.addEventListener('click', () => { const { d, idx } = peek; peekClose(true); if (d) openFocus(d, idx); });
peekFrame.addEventListener('load', () => {
  let doc; try { doc = peekFrame.contentDocument; } catch (_) { return; }
  if (doc) doc.addEventListener('keydown', (e) => { if (e.key === 'Escape') peekClose(); });
});

// No idle auto-tour: clusters open only on a deliberate hover or click.
function userInput() {}

// ----------------------------------------------------------------------------
// focus viewer
// ----------------------------------------------------------------------------
let focusCluster = null, focusIdx = -1, focusFrom = null;
async function showFocusReport(idx) {
  const d = focusCluster, report = d.reports[idx];
  focusIdx = idx;
  els.focusTitle.querySelector('b').textContent = report.title || 'Report';
  els.focusTitle.querySelector('span').textContent = [d.name, report.live ? 'Live' : fmtLong(report.date), report.bot].filter(Boolean).join(' · ');
  els.focusPos.textContent = `${idx + 1} of ${d.reports.length}`;
  els.focusPrev.disabled = idx <= 0;
  els.focusNext.disabled = idx >= d.reports.length - 1;
  els.focusOpen.href = report.live ? report.href : new URL(report.href, HUB_BASE).href;
  els.focusFrame.removeAttribute('src');
  if (report.live) { els.focusFrame.removeAttribute('srcdoc'); els.focusFrame.src = report.href; return; }
  els.focusFrame.srcdoc = '<body style="margin:0;background:#0C0A22"></body>';
  try {
    const html = await loadReportHtml(report);
    if (focusCluster !== d || focusIdx !== idx) return;
    els.focusFrame.srcdoc = prepareHtml(html, report);
  } catch (_) {
    if (focusCluster !== d || focusIdx !== idx) return;
    els.focusFrame.srcdoc = '<body style="margin:0;display:grid;place-items:center;height:100vh;font:16px system-ui;background:#0C0A22;color:#FFB38A">Could not load this report.</body>';
  }
}
function openFocus(d, idx) {
  if (!d || !d.reports[idx]) return;
  focusCluster = d;
  focusFrom = document.activeElement;
  els.focus.hidden = false;
  document.body.style.overflow = 'hidden';
  showFocusReport(idx);
  if (!reducedMotion && els.focus.animate) els.focus.animate([{ opacity: 0, transform: 'scale(0.98)' }, { opacity: 1, transform: 'none' }], { duration: 220, easing: 'cubic-bezier(0.2,0.8,0.2,1)' });
  document.title = `${d.reports[idx].title} · BCS Reports Dashboard`;
  els.focusBack.focus({ preventScroll: true });
}
function closeFocus() {
  if (els.focus.hidden) return;
  els.focus.hidden = true;
  els.focusFrame.removeAttribute('src');
  els.focusFrame.srcdoc = '';
  document.body.style.overflow = '';
  focusCluster = null; focusIdx = -1;
  document.title = 'BCS Reports Dashboard';
  if (focusFrom && focusFrom.focus) focusFrom.focus({ preventScroll: true });
}
els.focusBack.addEventListener('click', closeFocus);
els.focusPrev.addEventListener('click', () => { if (focusIdx > 0) showFocusReport(focusIdx - 1); });
els.focusNext.addEventListener('click', () => { if (focusCluster && focusIdx < focusCluster.reports.length - 1) showFocusReport(focusIdx + 1); });
els.focusFrame.addEventListener('load', () => {
  let doc;
  try { doc = els.focusFrame.contentDocument; } catch (_) { return; }
  if (doc) doc.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeFocus(); });
});
addEventListener('keydown', (e) => {
  if (e.key !== 'Escape') return;
  if (peek.open) peekClose();
  else if (!els.focus.hidden) closeFocus();
  else if (state.pin || state.hover) { document.querySelectorAll('.cell[data-cluster]').forEach((c) => { c.dataset.noRehover = '1'; }); state.pin = null; state.hover = null; update(); }
});

// ----------------------------------------------------------------------------
// toast, refresh, lock
// ----------------------------------------------------------------------------
let toastTimer = 0;
function toast(msg) {
  els.toast.textContent = msg;
  els.toast.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { els.toast.hidden = true; }, 2600);
}
function applyManifest(manifest, announce) {
  const stamp = JSON.stringify([manifest.lands || [], manifest.stats || {}, manifest.center || null, localIso()]);
  const changed = stamp !== manifestStamp;
  feedGeneratedAt = manifest.generatedAt || '';
  if (changed) {
    const before = reportCount();
    center = manifest.center || null;
    clusters = buildClusters(manifest);
    stats = manifest.stats || { tiles: [], clusters: {} };
    manifestStamp = stamp;
    if (state.pin && !clusters.some((d) => d.id === state.pin)) state.pin = null;
    if (!movedRecently()) state.hover = null;   // a background refresh never opens or keeps open a cluster by itself
    buildClusterDom();
    renderTiles();
    update();
    const after = reportCount();
    if (announce && before) toast(after > before ? `${after - before} new report${after - before === 1 ? '' : 's'} arrived` : 'Reports updated');
  } else if (announce === 'manual') toast('Already up to date');
  renderHeader();
}
let refreshing = false;
async function refresh(manual = false) {
  if (refreshing || !hashed) return;
  refreshing = true;
  if (manual) els.btnRefresh.disabled = true;
  try {
    applyManifest(await loadManifest(), manual ? 'manual' : true);
  } catch (err) {
    if (err.message === 'locked') { location.reload(); return; }
    if (manual) toast('Could not reach the reports feed');
  } finally { refreshing = false; els.btnRefresh.disabled = false; }
}
els.btnRefresh.addEventListener('click', () => refresh(true));
els.btnLock.addEventListener('click', () => {
  try { localStorage.removeItem(LS_PASS); localStorage.removeItem(LS_EXP); } catch (_) {}
  location.reload();
});

// ----------------------------------------------------------------------------
// boot + password gate
// ----------------------------------------------------------------------------
function start(manifest) {
  els.loading.hidden = true;
  els.gate.hidden = true;
  els.app.hidden = false;
  state.cols = colsFor();
  applyManifest(manifest, false);
  addEventListener('resize', measure);
  const wanted = decodeURIComponent(location.hash.slice(1));
  if (clusters.some((d) => d.id === wanted)) { state.pin = wanted; update(); }
  setInterval(() => { if (!document.hidden) refresh(false); }, REFRESH_MS);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(false); });
}
function showGate(message) {
  els.loading.hidden = true;
  els.gate.hidden = false;
  if (message) els.gateErr.textContent = message;
  els.gatePass.focus();
}
els.gateForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const pw = els.gatePass.value;
  if (!pw) return;
  els.gateSubmit.disabled = true;
  els.gateSubmit.textContent = 'Unlocking…';
  els.gateErr.textContent = '';
  try {
    if (!hubCipher) hubCipher = extractCipher(await fetchText(HUB_BASE + 'index.html'));
    const h = await hashPassword(pw, hubCipher.salt);
    const html = await decode(hubCipher.msg, h);
    if (html == null) {
      els.gateErr.textContent = "That password didn't work. Try again.";
      els.gatePass.select();
    } else {
      hashed = h;
      if (els.gateRemember.checked) remember(h);
      els.gatePass.value = '';
      start(parseManifest(html));
    }
  } catch (_) {
    els.gateErr.textContent = 'Could not reach the reports feed. Check your connection and try again.';
  } finally {
    els.gateSubmit.disabled = false;
    els.gateSubmit.textContent = 'Unlock';
  }
});

(async function boot() {
  hashed = readRemembered();
  try {
    start(await loadManifest());
  } catch (err) {
    if (err.message === 'locked') showGate('');
    else showGate('Could not reach the reports feed. Check your connection and try again.');
  }
})();
