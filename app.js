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
const IDLE_TOUR_MS = 45 * 1000;               // gentle auto-tour after 45s without input (design's autoDemo)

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
  clusters: $('clusters'), toast: $('toast'),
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
const reportCount = () => clusters.filter((d) => !d.live).reduce((n, d) => n + d.n, 0);
const newCount = () => clusters.filter((d) => !d.live).reduce((n, d) => n + d.fresh, 0);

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
  els.heroSub.textContent = `${total} report${total === 1 ? '' : 's'} across ${clusters.length} cluster${clusters.length === 1 ? '' : 's'} · ${n} new today`;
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
    b.title = t.live ? `Source: ${t.source || ''}` : `No feed yet — ${t.need || ''}`;
    b.setAttribute('aria-label', `${t.label} ${t.live ? t.value : 'no feed yet'}. Show ${t.cluster} cluster`);
    const lab = el('span', 't-label'); const dot = el('i'); dot.style.background = color;
    lab.append(dot, el('span', '', t.label));
    const row = el('span', 't-row');
    row.append(el('span', 't-value', t.live ? t.value : '—'));
    const note = el('span', 't-note', t.live ? (t.note || '') : 'No feed yet');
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
    b.append(el('span', 't-src', t.live ? (t.stale ? 'STALE · ' : '') + shortSource(t.source) : shortNeed(t.need)));
    b.addEventListener('click', () => {
      if (clusters.some((c) => c.id === t.cluster)) { userInput(); state.pin = t.cluster; state.hover = null; update(); }
    });
    els.tiles.append(b);
  }
}
const shortSource = (s) => String(s || '').replace(/ via MCP \(read-only\)/, '').replace(/ & Cash Position Tracker \(Finance Manager\)/, '').replace(/ \(public, this week\)/, '').split(' · ')[0];
const shortNeed = (s) => (/GA4|Google Analytics/.test(s || '') ? 'Needs a GA4 / traffic feed' : /Amex/.test(s || '') ? 'Needs a recurring Amex report' : 'No feed yet');

// ----------------------------------------------------------------------------
// clusters (port of the design's renderVals)
// ----------------------------------------------------------------------------
const state = { hover: null, pin: null, demo: null, cols: 5 };
const rgba = (hex, a) => { const n = parseInt(hex.slice(1), 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; };
const px = (v) => `${Math.round(v * 10) / 10}px`;
const off = (v) => `${v < 0 ? '- ' : '+ '}${Math.round(Math.abs(v) * 10) / 10}px`;
const S = (node, styles) => { for (const k in styles) node.style[k] = styles[k]; };
let nodes = [];   // per cluster DOM refs

function chipPlan(d) {
  let chipCount, moreN = 0;
  if (d.n <= 7) chipCount = d.n;
  else { const k = Math.min(d.n, 6); moreN = d.n - k; chipCount = k + 1; }
  return { chipCount, moreN };
}

function buildClusterDom() {
  els.clusters.textContent = '';
  nodes = clusters.map((d, ci) => {
    const cell = el('div', 'cell');
    const inner = el('div', 'inner');
    const ring = el('div', 'ring'); ring.setAttribute('aria-hidden', 'true');
    const core = el('button', 'core'); core.type = 'button';
    const burst = el('span', 'burst'); burst.setAttribute('aria-hidden', 'true');
    core.append(burst, el('span', 'hv', d.head[0]), el('span', 'hl', d.head[1]));
    S(core, { borderColor: d.color, boxShadow: `0 0 0 6px ${rgba(d.color, 0.12)}, 0 0 44px ${rgba(d.color, 0.22)}` });
    burst.style.borderColor = d.color;
    core.querySelector('.hl').style.color = d.color;
    core.addEventListener('click', () => {
      userInput();
      if (state.pin === d.id) { state.pin = null; state.hover = null; } else { state.pin = d.id; state.hover = d.id; }
      update();
    });
    core.addEventListener('focus', () => { if (state.hover !== d.id) { state.hover = d.id; update(); } });
    cell.addEventListener('mouseenter', () => { userInput(); if (state.hover !== d.id) { state.hover = d.id; update(); } });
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
      m.setAttribute('aria-label', isMore ? `Open the other ${moreN} ${d.unit}` : `Open report: ${title}`);
      m.addEventListener('click', (e) => { e.stopPropagation(); userInput(); openFocus(d, isMore ? chipCount - 1 : k); });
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
    els.clusters.append(cell);
    return { d, ci, cell, inner, ring, core, burst, moons, label, cs, empty, n };
  });
  els.clusters.onmouseleave = () => { if (state.hover) { state.hover = null; update(); } };
}

function update() {
  const cols = state.cols;
  const active = state.hover || state.pin || state.demo || null;
  const idx = clusters.findIndex((d) => d.id === active);
  const aCol = idx >= 0 ? idx % cols : -1;
  const aRow = idx >= 0 ? Math.floor(idx / cols) : -1;
  const rows = Math.ceil(clusters.length / cols);
  const restH = cols === 1 ? 240 : 300;
  const colParts = [], rowParts = [];
  for (let c = 0; c < cols; c++) colParts.push(c === aCol ? '2.8fr' : '1fr');
  for (let r = 0; r < rows; r++) rowParts.push(aRow < 0 ? `${restH}px` : (r === aRow ? '400px' : (cols === 5 ? '200px' : `${restH}px`)));
  els.clusters.style.gridTemplateColumns = colParts.join(' ');
  els.clusters.style.gridTemplateRows = rowParts.join(' ');

  for (const N of nodes) {
    const { d, ci } = N;
    const isA = active === d.id;
    const dim = !!active && !isA;
    const n = N.n;
    const D0 = 108 + 3 * n;
    const size = isA ? 150 : D0;
    const r = D0 / 2 + (dim ? 7 : 18);
    const { chipCount } = chipPlan(d);
    N.cell.classList.toggle('active', isA);
    S(N.cell, { borderColor: isA ? rgba(d.color, 0.5) : 'rgba(255,255,255,0)', background: isA ? 'rgba(255,255,255,0.04)' : 'rgba(255,255,255,0)', opacity: dim ? 0.45 : 1 });
    N.inner.style.transform = `scale(${dim && cols === 5 ? 0.8 : 1})`;
    S(N.ring, { left: `calc(50% - ${px(r)})`, top: `calc(50% - ${px(22 + r)})`, width: px(2 * r), height: px(2 * r), opacity: isA ? 0 : 1 });
    S(N.core, {
      width: px(size), height: px(size),
      left: isA ? '29px' : `calc(50% - ${px(size / 2)})`,
      top: isA ? 'calc(50% - 80px)' : `calc(50% - ${px(22 + size / 2)})`,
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
        const y = (k - (chipCount - 1) / 2) * 50;
        const x = 96 + Math.sqrt(40000 - y * y) - 132.3;
        st = { left: px(104 + x), top: `calc(50% ${off(y - 25)})`, width: `calc(100% - ${px(104 + x + 16)})`, height: '40px',
          padding: '0 12px', borderRadius: '12px', borderColor: isNew ? d.color : 'rgba(255,255,255,0.16)', background: 'rgba(255,255,255,0.06)',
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
    S(N.cs, { opacity: isA ? 1 : 0, transitionDelay: isA ? '0.18s' : '0s' });
    if (N.empty) S(N.empty, { left: '210px', top: 'calc(50% - 30px)', opacity: isA ? 1 : 0, transitionDelay: isA ? '0.2s' : '0s' });
  }
}

const colsFor = () => { const w = window.innerWidth || 1440; return w < 720 ? 1 : (w < 1100 ? 3 : 5); };
function measure() {
  const cols = colsFor();
  if (cols !== state.cols) { state.cols = cols; update(); }
}

// Idle auto-tour (the design's autoDemo), only after a long pause and never while hovering or pinned.
let lastInput = Date.now(), tourStep = 0;
function userInput() { lastInput = Date.now(); if (state.demo) { state.demo = null; tourStep = 0; update(); } }
setInterval(() => {
  if (reducedMotion || !clusters.length || els.app.hidden || !els.focus.hidden) return;
  if (state.hover || state.pin || Date.now() - lastInput < IDLE_TOUR_MS) { if (state.demo) { state.demo = null; update(); } return; }
  const ids = clusters.map((d) => d.id);
  const next = tourStep % 3 < 2 ? ids[Math.floor(tourStep / 3) % ids.length] : null;
  tourStep++;
  if (next !== state.demo) { state.demo = next; update(); }
}, 1300);
['pointermove', 'keydown', 'touchstart', 'wheel'].forEach((ev) => addEventListener(ev, () => { lastInput = Date.now(); if (state.demo) { state.demo = null; update(); } }, { passive: true }));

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
  if (!els.focus.hidden) closeFocus();
  else if (state.pin || state.hover) { state.pin = null; state.hover = null; update(); }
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
  const stamp = JSON.stringify([manifest.lands || [], manifest.stats || {}, localIso()]);
  const changed = stamp !== manifestStamp;
  feedGeneratedAt = manifest.generatedAt || '';
  if (changed) {
    const before = reportCount();
    clusters = buildClusters(manifest);
    stats = manifest.stats || { tiles: [], clusters: {} };
    manifestStamp = stamp;
    if (state.pin && !clusters.some((d) => d.id === state.pin)) state.pin = null;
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
