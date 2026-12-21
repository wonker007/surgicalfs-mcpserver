'use strict';
// SurgicalFS control panel. Every server-derived string reaches the DOM through
// textContent (the el() helper) — never through innerHTML. The only innerHTML
// writes are the sparkline / histogram SVGs, built from numbers and fixed labels.

// Refuse to run inside a frame (clickjacking): read nothing, start nothing.
if ((() => { try { return window.top !== window.self; } catch (_) { return true; } })()) {
  const p = document.createElement('p');
  p.textContent = 'Open the dashboard in its own tab.';
  document.body.replaceChildren(p);
} else {
  main();
}

function main() {
// L1/L1b/L1c: for the first second after the page is shown (at start and on
// every pageshow, e.g. a back/forward restore) input is ignored, so a page that
// sends the browser "back" here between the two clicks of a double-click cannot
// land the second click on a control. The pause follows each PRESS, per source,
// and a press that is still down is never forgotten:
//  - A pointer (by pointerId; 'mouse<button>' without pointer events) pressed
//    inside the pause is remembered until 500 ms after its own pointerup /
//    pointercancel (a tap's compatibility mouse events and click come in a
//    later task), or until a fresh press of the same pointer after the pause
//    (its release went unseen: forget it and let the new press through).
//  - A key (by e.code) pressed inside the pause is remembered until one task
//    after its own keyup, or until a fresh, non-repeat keydown of the same code
//    after the pause (forget it and let it through). Its repeats and keyup are
//    blocked for as long as it is held; it blocks nothing else, so a key whose
//    release is never seen cannot make the page unusable (a click made from
//    that key cannot happen: its keydown was cancelled).
// click / dblclick / auxclick / contextmenu and mousedown / mouseup are blocked
// inside the pause and while any POINTER is remembered (including its linger).
// Only pageshow (a new pause) resets the memory. No visual change.
let shownAt = performance.now();
const heldPointers = new Map(); // pointerId (or 'mouse<button>') -> { upAt }
const heldKeys = new Set();     // e.code values
window.addEventListener('pageshow', () => {
  shownAt = performance.now();
  heldPointers.clear();
  heldKeys.clear();
});
const inPause = () => performance.now() - shownAt < 1000;
// True while a pointer is remembered; drops pointers whose 500 ms linger is over.
const pointerHeld = () => {
  const now = performance.now();
  for (const [k, p] of heldPointers) if (p.upAt != null && now - p.upAt >= 500) heldPointers.delete(k);
  return heldPointers.size > 0;
};
const pointerEvents = 'PointerEvent' in window;
// `block(e)` returns true to swallow the event (capture phase, before any control).
const guard = (type, block) => document.addEventListener(type, e => {
  if (block(e)) { e.stopImmediatePropagation(); e.preventDefault(); }
}, true);
// A press of a pointer: remembered inside the pause; after it, a press of a
// remembered pointer means its release went unseen — forget it, let it through.
const pressPointer = key => {
  if (inPause()) { heldPointers.set(key, { upAt: null }); return true; }
  heldPointers.delete(key);
  return false;
};
// A pointer release: block it and start the 500 ms linger.
const releasePointer = key => {
  pointerHeld(); // drop finished lingers first
  const p = heldPointers.get(key);
  if (!p) return false;
  if (p.upAt == null) p.upAt = performance.now();
  return true;
};
guard('pointerdown', e => pressPointer(e.pointerId));
for (const type of ['pointerup', 'pointercancel']) {
  guard(type, e => releasePointer(e.pointerId) || inPause());
}
guard('mousedown', e => {
  if (!pointerEvents && pressPointer('mouse' + e.button)) return true;
  return inPause() || pointerHeld();
});
guard('mouseup', e => {
  if (!pointerEvents && releasePointer('mouse' + e.button)) return true;
  return inPause() || pointerHeld();
});
guard('keydown', e => {
  if (heldKeys.has(e.code) && e.repeat) return true; // a remembered key, still held
  if (inPause()) { heldKeys.add(e.code); return true; }
  heldKeys.delete(e.code);                          // a fresh press after the pause
  return false;
});
guard('keyup', e => {
  if (!heldKeys.has(e.code)) return inPause();
  setTimeout(() => heldKeys.delete(e.code), 0);
  return true;
});
for (const type of ['click', 'dblclick', 'auxclick', 'contextmenu']) {
  guard(type, () => inPause() || pointerHeld());
}

// Linking (0.7.3). The page holds no secret, and the dashboard key never leaves
// this browser: it is not sent, not put in an address and not kept as text. The
// pasted key is imported at once as a signing key that cannot be exported (the
// browser's own cryptography), kept in the browser's database (IndexedDB) for
// this address, and the text is dropped. (No page's script can read the key out of
// there, and a false page cannot either. The browser writes it into its profile
// folder, though: a program that runs as the operator and can read that folder can
// read it.) To get the control token of a server
// start the page asks the server for a nonce (POST /session {begin}) and answers
// it with a proof — HMAC-SHA256 over a fixed line and the nonce — that only the
// holder of the key can make. The control token is kept in memory only, never
// stored. A program that answers in the server's place gets a proof over ITS nonce
// and nothing else.
let CTL_TOKEN = '';     // the control token of this server start (memory only)
let OWN = '';           // the server's own address, as the server put it in the page ('' if none)
let AT_OWN = false;     // this page was opened at that address
let TAB_KEY = null;     // a key kept for this tab only, where the browser cannot keep it: { key|raw, mark }
let appStarted = false;
let linkLost = false;   // the server did not accept the key this browser keeps (or there is none)
let keptRefused = false; // the key this browser keeps was refused (the card offers to forget it)
let refusedMark = '';   // the mark of the key whose proof the server refused (what "Forget it" may delete)
let linkedMark = '';    // the mark of the key this page linked with last (what "Unlink all" may delete)
let lastRenewal = '';   // '' | 'refused' | 'unreachable' | 'nokey' | 'unlinked': why the page is not let in
function authHeaders() { return { 'Authorization': 'Bearer ' + CTL_TOKEN, 'X-SurgicalFS-Ctl': '1' }; }
const TABS = ['overview', 'access', 'tools', 'usage', 'logs', 'settings'];
const LAT_BUCKETS = [
  ['lt_1ms', '<1 ms'], ['lt_10ms', '<10 ms'], ['lt_50ms', '<50 ms'], ['lt_100ms', '<100 ms'],
  ['lt_500ms', '<500 ms'], ['lt_1s', '<1 s'], ['lt_5s', '<5 s'], ['gte_5s', '5 s+'],
];
const MODE_LABEL = { off: 'Off', auto_approve: 'Open, no sign-in', full: 'Sign-in required' };
const CATEGORY_LABEL = {
  inspect: 'Inspect files', search: 'Search', mutate: 'Edit files', json: 'JSON', csv: 'CSV',
  document: 'Documents', spreadsheet: 'Spreadsheets', manage: 'Write, copy and move',
  directory: 'Folders', utility: 'Utilities', compat: 'Standard filesystem tools',
};
const MiB = 1048576;

// ── Small helpers ──
function $(id) { return document.getElementById(id); }
// Escapes for text and attribute contexts (kept for the SVG labels).
function escHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
// Build an element. Strings become text nodes; `text` sets textContent;
// `on<event>` props become listeners. Never parses HTML.
function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k === 'dataset') Object.assign(n.dataset, v);
      else if (k.startsWith('on') && typeof v === 'function') n.addEventListener(k.slice(2), v);
      else if (k === 'checked' || k === 'disabled' || k === 'indeterminate' || k === 'value') n[k] = v;
      else n.setAttribute(k, v === true ? '' : String(v));
    }
  }
  for (const c of kids.flat()) {
    if (c == null || c === false) continue;
    n.append(c instanceof Node ? c : String(c));
  }
  return n;
}
function setKids(node, kids) { node.replaceChildren(...kids.filter(k => k != null && k !== false)); }
function plural(n, one, many) { return n + ' ' + (n === 1 ? one : (many || one + 's')); }
function fmtBytes(b) {
  if (b == null) return '—';
  if (b < 1024) return b + ' B';
  if (b < MiB) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1024 * MiB) return (b / MiB).toFixed(1) + ' MB';
  return (b / (1024 * MiB)).toFixed(2) + ' GB';
}
function fmtNum(n) {
  if (n == null) return '—';
  if (n < 1000) return String(Math.round(n));
  if (n < 1e6) return (n / 1e3).toFixed(1) + 'K';
  if (n < 1e9) return (n / 1e6).toFixed(1) + 'M';
  return (n / 1e9).toFixed(1) + 'G';
}
function fmtUptime(s) {
  if (s == null) return '—';
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m`;
  return `${s}s`;
}
function hms(d) {
  const p = n => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function fmtClock(iso) { const d = new Date(iso); return isNaN(d) ? String(iso || '') : hms(d); }
function ago(unixSecs) {
  if (!unixSecs) return '';
  const s = Math.max(0, Math.round(Date.now() / 1000 - unixSecs));
  if (s < 45) return 'just now';
  if (s < 3600) return Math.round(s / 60) + ' min ago';
  if (s < 86400) return plural(Math.round(s / 3600), 'hour') + ' ago';
  return plural(Math.round(s / 86400), 'day') + ' ago';
}
function fmtDate(unixSecs) {
  if (!unixSecs) return '';
  return new Date(unixSecs * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}
function fmtMiB(b) { const v = b / MiB; return Number.isInteger(v) ? String(v) : v.toFixed(2).replace(/\.?0+$/, ''); }
function store(key, val) { try { if (val === undefined) return localStorage.getItem('sfs.' + key); localStorage.setItem('sfs.' + key, val); } catch (_) { return null; } return null; }
function unstore(key) { try { localStorage.removeItem('sfs.' + key); } catch (_) { /* storage unavailable */ } }

// Inline result next to an action. kind: ok (applied) | staged (restart) | err | info.
const resultTimers = {};
function say(id, kind, text, keepMs) {
  const n = $(id);
  if (!n) return;
  n.className = 'result ' + kind;
  n.textContent = text;
  clearTimeout(resultTimers[id]);
  const ms = keepMs === undefined ? (kind === 'err' ? 0 : 12000) : keepMs;
  if (ms) {
    resultTimers[id] = setTimeout(() => {
      n.textContent = '';
      // Cards kept visible only to show this message can now hide again.
      if (OAUTH && currentTab === 'access' && ['reqResult', 'appResult', 'personResult'].includes(id)) renderAccess(true);
    }, ms);
  }
}
function clearSay(id) { const n = $(id); if (n) n.textContent = ''; clearTimeout(resultTimers[id]); }

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    if (btn) { const t = btn.textContent; btn.textContent = 'Copied'; setTimeout(() => { btn.textContent = t; }, 1500); }
  } catch (_) {
    if (btn) { btn.textContent = 'Copy failed'; }
  }
}

// ── The dashboard key and the control token ──
const PROOF_PREFIX = 'surgicalfs dashboard session v1\n';
const KEY_DB = 'surgicalfs-dashboard', KEY_STORE = 'link', KEY_RECORD = 'key';
const text8 = new TextEncoder();
const HAS_SUBTLE = !!(window.crypto && window.crypto.subtle && typeof window.crypto.subtle.importKey === 'function');
function toHex(bytes) { return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join(''); }

// A small SHA-256 and HMAC-SHA256, used only where the browser offers no
// cryptography on this address (the key then lives in this tab's memory only).
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
function sha256(bytes) {
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const n = bytes.length;
  const total = ((n + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(total);
  buf.set(bytes);
  buf[n] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(total - 8, Math.floor(n / 0x20000000), false);
  view.setUint32(total - 4, (n << 3) >>> 0, false);
  const w = new Uint32Array(64);
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15], b = w[i - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K256[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i], false);
  return out;
}
function hmacSha256(key, msg) {
  const k = new Uint8Array(64);
  k.set(key.length > 64 ? sha256(key) : key);
  const inner = new Uint8Array(64 + msg.length), outer = new Uint8Array(96);
  for (let i = 0; i < 64; i++) { inner[i] = k[i] ^ 0x36; outer[i] = k[i] ^ 0x5c; }
  inner.set(msg, 64);
  outer.set(sha256(inner), 64);
  return sha256(outer);
}
async function sha256Of(bytes) {
  if (HAS_SUBTLE) { try { return new Uint8Array(await window.crypto.subtle.digest('SHA-256', bytes)); } catch (_) { /* use ours */ } }
  return sha256(bytes);
}

// The browser's database (IndexedDB): one database, one store, one record — the
// signing key (a CryptoKey that cannot be exported) and its mark. Every call opens
// the database anew, so a key that another tab has just stored is the key used.
function keyDb(mode, work) {
  return new Promise((resolve, reject) => {
    const open = window.indexedDB.open(KEY_DB, 1);
    open.onupgradeneeded = () => { try { open.result.createObjectStore(KEY_STORE); } catch (_) { /* it is there */ } };
    open.onerror = () => reject(open.error || new Error('The browser keeps no data here.'));
    open.onblocked = () => reject(new Error('The browser database is busy.'));
    open.onsuccess = () => {
      const db = open.result;
      try {
        const tx = db.transaction(KEY_STORE, mode);
        const req = work(tx.objectStore(KEY_STORE));
        tx.oncomplete = () => { db.close(); resolve(req ? req.result : undefined); };
        tx.onerror = tx.onabort = () => { db.close(); reject(tx.error || new Error('The browser database failed.')); };
      } catch (e) { try { db.close(); } catch (_) { /* closed */ } reject(e); }
    };
  });
}
// The key this browser keeps now, or null: a key kept for this tab only, else the
// one in the database, read anew.
async function readKey() {
  if (TAB_KEY) return TAB_KEY;
  try {
    const rec = await keyDb('readonly', s => s.get(KEY_RECORD));
    return rec && (rec.key || rec.raw) && typeof rec.mark === 'string' ? rec : null;
  } catch (_) { return null; }
}
// A key as this browser holds it: imported once as a signing key that cannot be
// exported (the text is dropped by the caller), with its mark — the first 8 hex
// digits of the text's SHA-256, which says which key it is and opens nothing.
// Without cryptography here the bytes are held in a variable instead.
async function makeKeyRec(text) {
  const bytes = text8.encode(text);
  const mark = toHex(await sha256Of(bytes)).slice(0, 8);
  if (HAS_SUBTLE) {
    try {
      const key = await window.crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      return { key, mark };
    } catch (_) { /* hold the bytes instead */ }
  }
  return { raw: bytes, mark };
}
// Every tab of this browser tells the others when it stores or deletes the key
// (where the browser has BroadcastChannel; the page works without it). The message
// holds nothing: the others look at what is kept.
let keyChannel = null;
try { if (typeof BroadcastChannel === 'function') keyChannel = new BroadcastChannel('surgicalfs-dashboard-key'); } catch (_) { keyChannel = null; }
function announceKeyChange() { try { if (keyChannel) keyChannel.postMessage('changed'); } catch (_) { /* nobody to tell */ } }
// Keep the key for the next visit if the browser lets us; otherwise for this tab.
async function keepKey(rec) {
  if (rec.key) {
    try { await keyDb('readwrite', s => s.put(rec, KEY_RECORD)); TAB_KEY = null; announceKeyChange(); return; } catch (_) { /* this tab only */ }
  }
  TAB_KEY = rec;
}
// Delete the key this browser keeps, whichever it is (the person asked).
async function dropKey() {
  TAB_KEY = null;
  try { await keyDb('readwrite', s => s.delete(KEY_RECORD)); } catch (_) { /* nothing was kept */ }
  announceKeyChange();
}
// Delete the kept key only when it is the one with this mark, looked at and deleted
// in ONE transaction: a key that another tab stored a moment ago is never deleted.
// Resolves whether it deleted.
async function dropKeyIf(mark) {
  if (TAB_KEY) { if (TAB_KEY.mark !== mark) return false; TAB_KEY = null; return true; }
  if (!mark) return false;
  let found = null;
  try {
    found = await keyDb('readwrite', s => {
      const g = s.get(KEY_RECORD);
      g.onsuccess = () => { if (g.result && g.result.mark === mark) s.delete(KEY_RECORD); };
      return g;
    });
  } catch (_) { return false; }
  const deleted = !!found && found.mark === mark;
  if (deleted) announceKeyChange();
  return deleted;
}
// The proof for a nonce: HMAC-SHA256 over the fixed line and the nonce, as 64
// lower-case hex digits.
async function proofOf(rec, nonce) {
  const msg = text8.encode(PROOF_PREFIX + nonce);
  if (rec.key) return toHex(new Uint8Array(await window.crypto.subtle.sign('HMAC', rec.key, msg)));
  return toHex(hmacSha256(rec.raw, msg));
}

const NONCE_FORM = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
async function postSession(body) {
  let r;
  try {
    r = await fetch('/session', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), cache: 'no-store', redirect: 'error', credentials: 'omit' });
  } catch (_) { return { status: 0 }; }
  let data = null;
  if (r.ok) { try { data = await r.json(); } catch (_) { /* not the answer we expect */ } }
  return { status: r.status, data };
}
// One exchange with a key in hand: ask for a nonce, answer it with the proof.
// Resolves 'ok' (CTL_TOKEN is set), 'refused' (the server does not accept this
// key), 'unreachable' (no usable answer), 'nokey' (the key cannot sign) or
// 'foreign' (this page is not at the server's own address: nothing is sent).
async function exchangeWith(rec) {
  if (!AT_OWN) return 'foreign';
  for (let attempt = 0; attempt < 2; attempt++) {
    const asked = await postSession({ begin: true });
    const nonce = asked.data && typeof asked.data.nonce === 'string' ? asked.data.nonce : '';
    // Only a nonce of the form the server makes (URL-safe text, one dot, at most 128
    // characters) is answered: what else a program in its place sends gets no proof.
    if (asked.status !== 200 || nonce.length > 128 || !NONCE_FORM.test(nonce)) return 'unreachable';
    let proof;
    try { proof = await proofOf(rec, nonce); } catch (_) { return 'nokey'; }
    const got = await postSession({ nonce, proof });
    if (got.status === 400 && attempt === 0) continue; // out of date: begin again, once
    if (got.status === 401) return 'refused';
    if (got.status === 200 && got.data && typeof got.data.token === 'string' && got.data.token) { CTL_TOKEN = got.data.token; linkedMark = rec.mark; return 'ok'; }
    return 'unreachable';
  }
  return 'unreachable';
}
// The same, with the key this browser keeps (read anew).
async function exchange() {
  const rec = await readKey();
  if (!rec) return 'nokey';
  const res = await exchangeWith(rec);
  if (res === 'refused') refusedMark = rec.mark;
  return res;
}
// The key in a pasted text: the key alone, or everything the command printed.
function keyFrom(text) {
  for (const word of String(text || '').split(/\s+/)) {
    const t = word.replace(/^[^A-Za-z0-9_-]+|[^A-Za-z0-9_-]+$/g, '');
    if (/^[A-Za-z0-9_-]{43}$/.test(t)) return t;
  }
  return '';
}
// After a 401: ask again by the same exchange, once for every request that waits
// on it. A key that is refused (or gone) ends the asking until this browser is
// linked again; nothing is deleted.
let renewing = null;
function renewToken() {
  if (!renewing) {
    renewing = (async () => {
      const res = await exchange();
      lastRenewal = res === 'ok' ? '' : res;
      if (res === 'refused' || res === 'nokey') { linkLost = true; keptRefused = res === 'refused'; }
      if (res === 'ok' && shuttingDown === 'restart') restartDone();
      return res === 'ok';
    })().finally(() => { renewing = null; });
  }
  return renewing;
}
// Can a request that was sent with `sentWith` and refused be sent once more? Yes
// when the token has changed meanwhile (another request was renewed first) or a new
// exchange gives one. Never when this page is not let in any more (it was unlinked,
// or the key it keeps was refused): nothing is asked for it.
async function tokenMoved(sentWith) {
  if (linkLost) return false;
  if (CTL_TOKEN !== sentWith) return true;
  return renewToken();
}
// One request with the control token. After a 401 (the server restarted and has
// a new token, or "Unlink all browsers" was pressed) a new exchange is made and
// the request sent once more; a refused request was never carried out, so sending
// it again is safe. Resolves the response, or null when this page is no longer
// let in. Throws when the server does not answer.
async function fetchAuthed(path, init) {
  if (linkLost) return null;
  for (let attempt = 0; attempt < 2; attempt++) {
    const sentWith = CTL_TOKEN;
    const r = await fetch(path, { ...(init || {}), headers: { ...((init && init.headers) || {}), ...authHeaders() }, redirect: 'error' });
    if (r.status !== 401) return r;
    if (attempt === 0 && await tokenMoved(sentWith)) continue;
    break;
  }
  onUnauthorized();
  return null;
}

// ── API ──
class ApiError extends Error {
  constructor(msg, status) { super(msg); this.status = status; }
}
async function api(path, body) {
  const init = {};
  if (body !== undefined) {
    init.method = 'POST';
    init.headers = { 'Content-Type': 'application/json' };
    init.body = JSON.stringify(body);
  }
  let r;
  try { r = await fetchAuthed(path, init); } catch (_) { throw new ApiError('The server did not answer.', 0); }
  if (!r) throw new ApiError('This page needs to be reloaded to reconnect.', 401);
  if (!r.ok) {
    let t = '';
    try { t = (await r.text()).trim(); } catch (_) { /* no body */ }
    throw new ApiError(t || ('The server answered ' + r.status + '.'), r.status);
  }
  return r.json();
}
function errText(e) { return (e && e.message) ? e.message : 'Something went wrong.'; }

// ── Theme ──
function setTheme(t) {
  document.documentElement.setAttribute('data-theme', t);
  const b = $('themeBtn');
  b.setAttribute('aria-label', t === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
  b.title = b.getAttribute('aria-label');
}
setTheme(store('theme') || (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));
$('themeBtn').addEventListener('click', () => {
  const t = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
  setTheme(t);
  store('theme', t);
  if (lastMetrics) renderOverview();
});

// ── Confirmation dialog ──
let modalResolve = null, modalReturnFocus = null;
function confirmDialog({ title, body, nodes, confirm, danger }) {
  $('modalTitle').textContent = title;
  if (nodes) setKids($('modalBody'), nodes);
  else $('modalBody').textContent = body;
  const c = $('modalConfirm');
  c.textContent = confirm || 'Confirm';
  c.className = 'btn ' + (danger ? 'danger' : 'primary');
  modalReturnFocus = document.activeElement;
  $('modalOverlay').hidden = false;
  $('modalCancel').focus();
  return new Promise(res => { modalResolve = res; });
}
function closeModal(ok) {
  $('modalOverlay').hidden = true;
  if (modalResolve) { modalResolve(ok); modalResolve = null; }
  if (modalReturnFocus && modalReturnFocus.focus) modalReturnFocus.focus();
}
$('modalCancel').addEventListener('click', () => closeModal(false));
$('modalConfirm').addEventListener('click', () => closeModal(true));
$('modalOverlay').addEventListener('click', e => { if (e.target === $('modalOverlay')) closeModal(false); });
document.addEventListener('keydown', e => {
  if ($('modalOverlay').hidden) return;
  if (e.key === 'Escape') { e.preventDefault(); closeModal(false); }
  if (e.key === 'Tab') { // keep focus inside the dialog
    const a = $('modalCancel'), b = $('modalConfirm');
    if (e.shiftKey && document.activeElement === a) { e.preventDefault(); b.focus(); }
    else if (!e.shiftKey && document.activeElement === b) { e.preventDefault(); a.focus(); }
  }
});

// ── Tabs (hash routing, roving focus, last tab remembered) ──
let currentTab = null;
function tabFromHash() { const h = location.hash.replace('#', ''); return TABS.includes(h) ? h : null; }
function showTab(name, focusTab) {
  if (!TABS.includes(name)) name = 'overview';
  const changed = name !== currentTab;
  currentTab = name;
  for (const t of TABS) {
    const btn = $('tab-' + t), panel = $('panel-' + t), on = t === name;
    btn.setAttribute('aria-selected', on ? 'true' : 'false');
    btn.tabIndex = on ? 0 : -1;
    panel.hidden = !on;
  }
  if (focusTab) $('tab-' + name).focus();
  if (location.hash !== '#' + name) history.replaceState(null, '', '#' + name);
  store('tab', name);
  if (changed) onTabShown(name);
}
document.querySelectorAll('.tab').forEach(btn => {
  btn.addEventListener('click', () => showTab(btn.dataset.tab));
  btn.addEventListener('keydown', e => {
    const i = TABS.indexOf(btn.dataset.tab);
    let j = null;
    if (e.key === 'ArrowRight') j = (i + 1) % TABS.length;
    else if (e.key === 'ArrowLeft') j = (i - 1 + TABS.length) % TABS.length;
    else if (e.key === 'Home') j = 0;
    else if (e.key === 'End') j = TABS.length - 1;
    if (j !== null) { e.preventDefault(); showTab(TABS[j], true); }
  });
});
window.addEventListener('hashchange', () => {
  const t = tabFromHash();
  if (t && appStarted) showTab(t);
});
document.addEventListener('click', e => {
  const g = e.target.closest('[data-goto]');
  if (g) { e.preventDefault(); showTab(g.dataset.goto); window.scrollTo(0, 0); }
});
function onTabShown(name) {
  // A client secret shown once is emptied as soon as the Access tab is left.
  if (name !== 'access') clearAppHandReveal();
  if (name === 'overview') renderOverview();
  else if (name === 'access') { if (OAUTH) renderAccess(true); loadOAuth(); loadAuth(); }
  else if (name === 'tools') loadTools();
  else if (name === 'usage') loadAnalytics();
  else if (name === 'logs') loadLogs();
  else if (name === 'settings') { loadLimits(); loadFolders(); renderServerFacts(); }
}

// ── Connection status, stale token, recovery ──
let pollFailures = 0, shuttingDown = null; // null | 'restart' | 'stop'
function setStatus(ok) {
  if (shuttingDown) return; // frozen at Restarting…/Stopped until the page reloads
  $('statusDot').className = 'dot ' + (ok ? 'ok' : 'bad');
  $('statusText').textContent = ok ? 'Running' : 'Not responding';
}
function onUnauthorized() {
  // A 401 that a new exchange did not mend. When the key this browser keeps was
  // refused (or is gone) the link card takes over and says what to do. Otherwise
  // the server could not be reached, or refused this page: say so; the polling goes
  // on, so the page tries again by itself. Nothing reloads the page.
  if (linkLost) { showLinkView(lastRenewal === 'nokey' || lastRenewal === 'unlinked' ? lastRenewal : 'refused'); return; }
  // After a restart started from this page the new process is simply not up yet.
  if (shuttingDown === 'restart' && lastRenewal === 'unreachable') return;
  setStatus(false);
  setKids($('staleText'), lastRenewal === 'unreachable'
    ? [el('b', { text: 'The server restarted.' }), ' This page could not reconnect by itself yet. It tries again every few seconds.']
    : [el('b', { text: 'The server refused this page.' }), ' It tries again every few seconds.']);
  $('staleToken').hidden = false;
}
$('btnReload').addEventListener('click', () => { poll(); });

// ── Polling ──
let POLL_MS = parseInt(store('poll'), 10) || 5000;
let pollTimer = null, tick = 0, lastHealth = null, lastMetrics = null;
async function poll() {
  tick++;
  try {
    const [h, m] = await Promise.all([api('/health'), api('/metrics')]);
    lastHealth = h; lastMetrics = m;
    pollFailures = 0;
    setStatus(true);
    $('recoveryPanel').hidden = true;
    $('staleToken').hidden = true;
    collectMetrics(m);
    renderHeader();
    if (currentTab === 'overview') renderOverview();
    if (currentTab === 'settings' && tick === 1) renderServerFacts();
  } catch (e) {
    if (e.status === 401) return;
    pollFailures++;
    setStatus(false);
    if (pollFailures >= 3 && shuttingDown !== 'restart') showRecovery();
    return;
  }
  // Light global poll: access requests (badge) + staged changes (restart bar).
  loadOAuth();
  if (tick % 6 === 0) { loadLogging(); loadAuth(); }
  if (currentTab === 'tools' && tick % Math.max(2, Math.round(10000 / POLL_MS)) === 0) loadTools();
}
function setPollInterval(ms) {
  POLL_MS = parseInt(ms, 10) || 5000;
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(poll, POLL_MS);
}
function stopPolling() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = null;
}
function showRecovery(summary) {
  if (summary) $('recoverySummary').textContent = summary;
  $('recoveryPanel').hidden = false;
}
function renderHeader() {
  const h = lastHealth || {};
  const bits = [];
  if (h.version) bits.push('v' + h.version);
  if (h.uptime_secs != null) bits.push('up ' + fmtUptime(h.uptime_secs));
  if (READY && READY.read_only) bits.push('read-only');
  $('topMeta').textContent = bits.length ? '· ' + bits.join(' · ') : '';
}

// ── Server restart / stop ──
async function serverAction(action) {
  if (shuttingDown) return;
  const ok = await confirmDialog(action === 'restart'
    ? { title: 'Restart the server?', confirm: 'Restart', body: 'Connected AI apps lose their connection for a moment. The service manager starts the server again and this page reconnects on its own.' }
    : { title: 'Stop the server?', confirm: 'Stop server', danger: true, body: 'The server shuts down and does NOT start again on its own. You will need to start the service manually.' });
  if (!ok) return;
  shuttingDown = action;
  $('btnRestart').disabled = true; $('btnStop').disabled = true; $('btnRestartNow').disabled = true;
  $('statusDot').className = 'dot pulse';
  $('statusText').textContent = action === 'restart' ? 'Restarting…' : 'Stopping…';
  try { await api('/admin/server', { action }); } catch (_) { /* the connection drops as it shuts down */ }
  if (action === 'stop') {
    $('statusText').textContent = 'Stopped';
    $('statusDot').className = 'dot bad';
    showRecovery('The server is stopped');
  } else {
    // Wait for the new process: polls fail, then answer 401 (a new token); the page
    // then asks for a new token by itself (no reload) and restartDone ends the wait.
    setTimeout(() => { if (shuttingDown === 'restart') showRecovery('The server has not come back yet'); }, 45000);
  }
}
// The restarted server answered a new exchange: this page is connected again.
function restartDone() {
  if (shuttingDown !== 'restart') return;
  shuttingDown = null;
  $('btnRestart').disabled = false; $('btnStop').disabled = false; $('btnRestartNow').disabled = false;
  $('recoveryPanel').hidden = true;
  setStatus(true);
  restartEvents();
  loadFolders(); // what the new start runs with: the restart bar's "allowed folders" ends
}
$('btnRestart').addEventListener('click', () => serverAction('restart'));
$('btnStop').addEventListener('click', () => serverAction('stop'));
$('btnRestartNow').addEventListener('click', () => serverAction('restart'));

// ── Restart bar (one for every restart-applied change) ──
let LOGGING = null; // last /admin/logging
// The MCP-access token: /admin/auth says whether a change waits for a restart.
function authPending() { return !!(AUTH && AUTH.restart_required); }
function renderRestartBar() {
  const what = [];
  if (OAUTH && OAUTH.restart_required) what.push('sign-in settings');
  if (LOGGING && LOGGING.restart_required) what.push('file logging');
  if (authPending()) what.push('access token');
  if (FOLDERS && FOLDERS.restart_required) what.push('allowed folders');
  $('restartBar').hidden = what.length === 0 || shuttingDown === 'stop';
  $('restartWhat').textContent = what.length ? '· ' + what.join(', ') : '';
}

// ══════════════ Overview ══════════════
const SPARK_MAX = 60;
const spark = { requests: [], errors: [], rss: [], lat: [] };
const latHistory = []; // [{t, b:[8 cumulative counts]}]
let histAnalytics = null; // { today:[8], week:[8] } from /analytics
function bucketsToArray(obj) { return LAT_BUCKETS.map(([k]) => Number((obj || {})[k]) || 0); }
function pushRing(a, v, max) { a.push(v); while (a.length > max) a.shift(); }
function collectMetrics(m) {
  const req = m.requests || {}, lat = m.latency || {}, proc = m.process || {};
  const total = req.total || 0;
  pushRing(spark.requests, Number(total) || 0, SPARK_MAX);
  pushRing(spark.errors, Number(req.errors) || 0, SPARK_MAX);
  pushRing(spark.rss, Number(proc.rss_bytes) || 0, SPARK_MAX);
  pushRing(spark.lat, (lat.sum_us != null && total) ? (Number(lat.sum_us) || 0) / total : 0, SPARK_MAX);
  pushRing(latHistory, { t: Date.now(), b: bucketsToArray(lat.buckets) }, 1500);
  while (latHistory.length > 2 && latHistory[0].t < Date.now() - 65 * 60000) latHistory.shift();
}
function deltas(arr) { const d = []; for (let i = 1; i < arr.length; i++) d.push(Math.max(0, arr[i] - arr[i - 1])); return d; }
function sparkSvg(values, color) {
  if (!values || values.length < 2) return '';
  const w = 72, h = 24;
  const min = Math.min(...values), max = Math.max(...values), range = (max - min) || 1;
  const step = w / (values.length - 1);
  const pts = values.map((v, i) => `${(i * step).toFixed(1)},${(h - 2 - ((v - min) / range) * (h - 4)).toFixed(1)}`).join(' ');
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="${color}" stroke-width="1.5" stroke-linejoin="round"/></svg>`;
}
function renderOverview() {
  renderAccessStrip();
  const m = lastMetrics;
  if (!m) return;
  const req = m.requests || {}, lat = m.latency || {}, proc = m.process || {};
  const total = req.total || 0, errors = req.errors || 0;
  $('mRequests').textContent = fmtNum(total);
  $('mErrors').textContent = fmtNum(errors);
  $('mErrors').className = 'm-value' + (errors > 0 ? ' bad' : '');
  const rate = total > 0 ? errors / total * 100 : 0;
  const rateEl = $('mErrRate');
  rateEl.textContent = (total > 0 ? rate.toFixed(1) : '0') + '% of requests' + (rate > 5 ? ' — high' : '');
  rateEl.className = 'm-sub' + (rate > 5 ? ' bad' : rate >= 1 ? ' warn' : '');
  const avgUs = (lat.sum_us != null && total) ? lat.sum_us / total : 0;
  $('mAvgLat').textContent = avgUs >= 1000 ? (avgUs / 1000).toFixed(1) + ' ms' : Math.round(avgUs) + ' µs';
  $('mInflight').textContent = req.in_flight != null ? req.in_flight : '—';
  $('mInflightSub').textContent = req.max_concurrent != null ? 'of ' + req.max_concurrent + ' at once' : '';
  if (proc.rss_bytes != null) $('mRss').textContent = fmtBytes(proc.rss_bytes);
  const h = lastHealth || {};
  const parts = [];
  if (h.pid != null) parts.push('Process ' + h.pid);
  if (proc.handle_count != null) parts.push(proc.handle_count + ' open handles');
  if (h.uptime_secs != null) parts.push('running for ' + fmtUptime(h.uptime_secs));
  if (m.tools) parts.push(m.tools.enabled + ' of ' + m.tools.total + ' tools on');
  $('processLine').textContent = parts.join(' · ');
  $('sparkRequests').innerHTML = sparkSvg(deltas(spark.requests), 'var(--accent)');
  $('sparkErrors').innerHTML = sparkSvg(deltas(spark.errors), rate >= 1 ? 'var(--bad)' : 'var(--accent)');
  $('sparkRss').innerHTML = sparkSvg(spark.rss, 'var(--accent)');
  $('sparkLat').innerHTML = sparkSvg(spark.lat, 'var(--accent)');
  renderHistogram();
}

// Latency histogram: "since start" = current cumulative buckets; a recent window =
// difference against the newest sample at least that old (time-based, so a change
// of refresh interval does not skew it).
function latencyWindow(minutes) {
  if (latHistory.length < 2) return null;
  const cur = latHistory[latHistory.length - 1];
  const cutoff = cur.t - minutes * 60000;
  let past = latHistory[0];
  for (let i = latHistory.length - 1; i >= 0; i--) { if (latHistory[i].t <= cutoff) { past = latHistory[i]; break; } }
  return { counts: cur.b.map((v, i) => Math.max(0, v - past.b[i])), partial: past.t > cutoff, spanMin: Math.round((cur.t - past.t) / 60000) };
}
function pctArray(counts) {
  const total = counts.reduce((a, b) => a + b, 0);
  return total > 0 ? counts.map(c => c / total * 100) : counts.map(() => 0);
}
function renderHistogram() {
  const sel = $('histRecent').value, cmp = $('histCompare').value;
  let counts, sub, label;
  if (sel === '0') {
    counts = latHistory.length ? latHistory[latHistory.length - 1].b : [0, 0, 0, 0, 0, 0, 0, 0];
    label = 'Since start'; sub = 'Share of tool calls by how long they took, since the server started';
  } else {
    const mins = parseInt(sel, 10), w = latencyWindow(mins);
    counts = w ? w.counts : [0, 0, 0, 0, 0, 0, 0, 0];
    label = 'Last ' + (mins === 60 ? 'hour' : mins + ' min');
    sub = 'Share of tool calls by how long they took, ' + label.toLowerCase()
      + (w && w.partial ? ` (this page has only been watching for ${Math.max(1, w.spanMin)} min)` : '');
  }
  const series = [{ label, cls: 's1', color: 'var(--accent)', counts }];
  if ((cmp === '24h' || cmp === 'both') && histAnalytics && histAnalytics.today) series.push({ label: 'Today', cls: 's2', color: 'var(--chart-2)', counts: histAnalytics.today });
  if ((cmp === '7d' || cmp === 'both') && histAnalytics && histAnalytics.week) series.push({ label: 'Last 7 days', cls: 's3', color: 'var(--chart-3)', counts: histAnalytics.week });
  $('histSub').textContent = sub;
  drawHistogram(series);
  setKids($('histLegend'), series.length > 1 || series[0].counts.some(Boolean)
    ? series.map(s => el('span', null, el('span', { class: 'swatch ' + s.cls }), s.label + ' · ' + plural(s.counts.reduce((a, b) => a + b, 0), 'call')))
    : []);
  if (cmp !== 'none' && histAnalytics && !histAnalytics.today && !histAnalytics.week) {
    $('histLegend').append(el('span', null, 'No history to compare with — turn on file logging in Logs.'));
  }
}
function drawHistogram(series) {
  if (!series.some(s => s.counts.some(Boolean))) {
    $('histChart').innerHTML = '<div class="hist-empty">No tool calls in this window yet</div>';
    return;
  }
  const W = 960, H = 230, ml = 44, mr = 6, mt = 12, mb = 28;
  const pw = W - ml - mr, ph = H - mt - mb, groupW = pw / 8, n = series.length, barW = Math.min(46, (groupW * 0.64) / n);
  const pcts = series.map(s => pctArray(s.counts));
  let svg = `<svg class="hist-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Response time distribution">`;
  for (let p = 0; p <= 100; p += 25) {
    const y = mt + ph - (p / 100) * ph;
    svg += `<line x1="${ml}" y1="${y.toFixed(1)}" x2="${W - mr}" y2="${y.toFixed(1)}" stroke="var(--border)" stroke-width="1"/>`;
    svg += `<text x="${ml - 8}" y="${y.toFixed(1)}" text-anchor="end" dominant-baseline="middle" font-size="13">${p}%</text>`;
  }
  LAT_BUCKETS.forEach(([, label], i) => {
    const gx = ml + i * groupW + (groupW - barW * n) / 2;
    series.forEach((s, si) => {
      const pct = pcts[si][i], bh = Math.max(pct > 0 ? 1.5 : 0, (pct / 100) * ph), x = gx + si * barW, y = mt + ph - bh;
      svg += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${(barW - 2).toFixed(1)}" height="${bh.toFixed(1)}" rx="2" fill="${s.color}"><title>${escHtml(s.label)}, ${escHtml(label)}: ${s.counts[i]} calls (${pct.toFixed(1)}%)</title></rect>`;
    });
    svg += `<text x="${(ml + i * groupW + groupW / 2).toFixed(1)}" y="${H - 8}" text-anchor="middle" font-size="14">${escHtml(label)}</text>`;
  });
  $('histChart').innerHTML = svg + '</svg>';
}
$('histRecent').addEventListener('change', renderHistogram);
$('histCompare').addEventListener('change', async () => {
  if ($('histCompare').value !== 'none' && !histAnalytics) await loadAnalytics();
  renderHistogram();
});

// Activity feed (SSE)
let MAX_FEED = parseInt(store('feed'), 10) || 100;
function addActivity(ev) {
  const feed = $('feed');
  const empty = $('feedEmpty');
  if (empty) empty.remove();
  const ok = ev.status === 'ok';
  const args = ev.args_summary || '';
  feed.prepend(el('div', { class: 'feed-row' + (ok ? '' : ' err') },
    el('span', { class: 'ts', text: hms(new Date()) }),
    el('span', { class: 'tn', text: ev.tool || '?', title: ev.tool || '' }),
    el('span', { class: 'args', text: args, title: args }),
    el('span', { class: 'dur', text: ev.duration_ms != null ? ev.duration_ms + ' ms' : '' }),
    el('span', { class: 'st ' + (ok ? 'ok' : 'bad'), text: ok ? 'OK' : 'Failed' })));
  while (feed.children.length > MAX_FEED) feed.lastChild.remove();
}
// The live feed is read with fetch + a stream reader, so it carries the same
// two headers as every other call (no token in a URL). Reconnects with
// back-off; on 401 (the server restarted, or "Unlink all browsers" ended the
// stream) a new exchange is made and the feed starts again; only a key that is
// refused (or gone) stops it, until this browser is linked again.
let evBackoff = 1000, evRefusals = 0, evGen = 0, evAbort = null;
function onServerEvent(type, data) {
  try {
    if (type === 'tool_call') addActivity(JSON.parse(data));
    else if (type === 'health') {
      const h = JSON.parse(data);
      if (currentTab !== 'overview') return;
      if (h.in_flight != null) $('mInflight').textContent = h.in_flight;
      if (h.rss_bytes != null) $('mRss').textContent = fmtBytes(h.rss_bytes);
    } else if (type === 'tool_toggle' && currentTab === 'tools') loadTools();
  } catch (_) { /* malformed event */ }
}
function onSseBlock(block) {
  let type = 'message';
  const data = [];
  for (const line of block.split(/\r?\n/)) {
    if (!line || line.startsWith(':')) continue; // comments are keep-alives
    const c = line.indexOf(':');
    const field = c < 0 ? line : line.slice(0, c);
    let v = c < 0 ? '' : line.slice(c + 1);
    if (v.startsWith(' ')) v = v.slice(1);
    if (field === 'event') type = v;
    else if (field === 'data') data.push(v);
  }
  if (data.length) onServerEvent(type, data.join('\n'));
}
// Start the feed anew (and end the one that runs): at the start, after a new key
// and token, after this browser was linked again.
function restartEvents() {
  evGen++;
  if (evAbort) { try { evAbort.abort(); } catch (_) { /* ended */ } }
  evBackoff = 1000;
  evRefusals = 0;
  startEvents(evGen);
}
function stopEvents() {
  evGen++;
  if (evAbort) { try { evAbort.abort(); } catch (_) { /* ended */ } }
}
async function startEvents(gen) {
  if (gen !== evGen || linkLost) return;
  const ctl = new AbortController();
  evAbort = ctl;
  const again = () => {
    if (gen !== evGen || shuttingDown === 'stop') return;
    setTimeout(() => startEvents(gen), evBackoff);
    evBackoff = Math.min(evBackoff * 2, 30000);
  };
  try {
    const sentWith = CTL_TOKEN;
    const r = await fetch('/events', { headers: authHeaders(), cache: 'no-store', redirect: 'error', signal: ctl.signal });
    if (gen !== evGen) return;
    if (r.status === 401) {
      const moved = await tokenMoved(sentWith);
      if (gen !== evGen) return;
      if (moved) {
        // A new token: connect again at once, the first time; a server that goes on
        // refusing is asked less and less often.
        evRefusals++;
        setTimeout(() => startEvents(gen), evRefusals === 1 ? 100 : evBackoff);
        evBackoff = Math.min(evBackoff * 2, 30000);
        return;
      }
      if (linkLost) { onUnauthorized(); return; }
      again();
      return;
    }
    if (!r.ok || !r.body) throw new Error('events ' + r.status);
    evBackoff = 1000;
    evRefusals = 0;
    const reader = r.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done || gen !== evGen) break;
      buf += dec.decode(value, { stream: true });
      let m;
      while ((m = /\r?\n\r?\n/.exec(buf))) {
        onSseBlock(buf.slice(0, m.index));
        buf = buf.slice(m.index + m[0].length);
      }
    }
  } catch (_) { /* network drop — retry below */ }
  again();
}

function renderConnTrace() {
  const r = READY;
  if (!r || !r.tunnel_url) { $('connTrace').hidden = true; return; }
  $('connTrace').hidden = false;
  setKids($('connPath'), [
    'AI app → ', el('code', { text: r.tunnel_url }), ' → tunnel on this computer → server ',
    el('code', { text: r.mcp_bind || '' }), '. This page runs separately on ', el('code', { text: r.control_bind || '' }),
    ' and is never reachable through the tunnel.',
  ]);
}

// ══════════════ /ready (server facts, read-only) ══════════════
let READY = null, READ_ONLY = false;
async function loadReady() {
  try {
    READY = await api('/ready');
    READ_ONLY = !!READY.read_only;
    $('recoveryLog').textContent = READY.log_dir ? 'Log files: ' + READY.log_dir : '';
    renderHeader();
    renderConnTrace();
    if (currentTab === 'settings') renderServerFacts();
    if (currentTab === 'tools') loadTools();
  } catch (_) { /* header stays as is */ }
}

// ══════════════ Access ══════════════
let OAUTH = null, oauthKey = '', AUTH = null;
const testResults = {};      // provider id → {ok, detail, at}
const openDetails = new Set(); // keys of row expanders the operator opened
let providerFormMode = null; // null | 'add' | provider id being edited
let flashKey = null;         // row to highlight after a move (e.g. 'app:<uri>')

async function loadOAuth() {
  try {
    const d = await api('/admin/oauth');
    applyOAuth(d);
  } catch (_) { /* keep the last render */ }
}
function applyOAuth(d) {
  OAUTH = d;
  const key = JSON.stringify(d);
  const changed = key !== oauthKey;
  oauthKey = key;
  renderBadge();
  renderRestartBar();
  if (currentTab === 'overview') renderAccessStrip();
  // Open invites count down, so they re-render on every poll.
  if (currentTab === 'access' && (changed || (Array.isArray(d.invites) && d.invites.length))) renderAccess(false);
}
// Only APP requests are actionable; people's sign-in attempts are informational
// (people are admitted by invite code or by email), so they do not count here.
function requestCount(d) { return d && d.requests ? (d.requests.apps || []).length : 0; }
function appLabel(a) { return a.display || a.target || targetOf(a.redirect_uri) || a.redirect_uri; }
function attemptVerified(p) { return p.verified != null ? !!p.verified : !!p.email_verified; }
function renderBadge() {
  const n = requestCount(OAUTH), b = $('accessBadge');
  b.hidden = n === 0;
  b.textContent = n;
  $('tab-access').setAttribute('aria-label', n ? `Access, ${plural(n, 'request')} waiting` : 'Access');
  document.title = (n ? `(${n}) ` : '') + 'SurgicalFS — Control panel';
}
// The configuration the NEXT start applies (staged when it differs, else running).
function staged(d) {
  const run = d.running || { mode: 'off', issuer: '', providers: [] };
  return d.pending || { mode: run.mode, issuer: run.issuer, providers: run.providers || [] };
}
function providerName(id) {
  if (!OAUTH) return id;
  const all = [...((OAUTH.running && OAUTH.running.providers) || []), ...((OAUTH.pending && OAUTH.pending.providers) || [])];
  const p = all.find(x => x.id === id);
  return p ? (p.name || p.id) : id;
}
function kindLabel(kind) {
  if (kind === 'oidc') return 'OpenID Connect';
  const p = ((OAUTH && OAUTH.presets) || []).find(x => x.kind === kind && x.id);
  return p ? p.label : kind;
}
function targetOf(uri) {
  // Same rule as the server's display: the host for https, the FULL address
  // for anything else (an app scheme can hide where it really goes).
  const m = /^https:\/\/([^/?#]*)/i.exec(uri || '');
  return m ? m[1] : (uri || '');
}

// One plain sentence for the current state.
function accessSummary(d) {
  const run = d.running;
  if (!run) return { tone: 'idle', icon: '–', text: 'Remote sign-in is only available when the server runs over HTTP.', short: 'Not available in this mode' };
  const access = d.access || { allowed_redirect_uris: [], identities: [] };
  // A blocked provider already refuses sign-ins, so it does not count as usable.
  const provs = (run.providers || []).filter(p => p.enabled && !p.blocked).length;
  const apps = (access.allowed_redirect_uris || []).length, people = (access.identities || []).length;
  const counts = `${plural(provs, 'sign-in provider')}, ${plural(apps, 'app')} and ${plural(people, 'person', 'people')} are allowed`
    + (access.allow_loopback_redirects ? ', plus apps on this computer.' : '.');
  let s;
  if (run.mode === 'full') {
    s = run.misconfigured
      ? { tone: 'bad', icon: '!', text: 'Sign-in is required, but it is not set up correctly — every sign-in is refused until this is fixed.', short: 'Sign-in required, but not working' }
      : { tone: 'ok', icon: '✓', text: 'Remote AI apps must sign in. ' + counts, short: `Sign-in required · ${plural(provs, 'provider')} · ${plural(apps, 'app')} · ${plural(people, 'person', 'people')}` };
  } else if (run.mode === 'auto_approve') {
    s = { tone: 'warn', icon: '!', text: 'Remote access is open: any app that reaches this address is let in without sign-in.' + (d.static_auth_enabled ? ' Apps that send the access token also work.' : ''), short: 'Open — no sign-in' };
  } else if (d.static_auth_enabled) {
    s = { tone: 'ok', icon: '✓', text: 'Sign-in is off. Remote apps need the access token to connect.', short: 'Access token only — sign-in is off' };
  } else {
    s = { tone: 'bad', icon: '!', text: 'Remote access is unprotected: sign-in is off and no access token is set. Anyone who can reach this server’s address can use it.', short: 'Unprotected — no sign-in and no access token' };
  }
  const next = staged(d);
  if (d.pending && next.mode !== run.mode) s.sub = `After a restart: ${MODE_LABEL[next.mode] || next.mode}.`;
  return s;
}
function renderAccessStrip() {
  if (!OAUTH) return;
  const s = accessSummary(OAUTH);
  $('stripDot').className = 'strip-dot dot ' + s.tone;
  $('stripText').textContent = 'Remote access: ' + s.short + (s.sub ? ' · ' + s.sub : '');
  const n = requestCount(OAUTH);
  $('stripReq').hidden = n === 0;
  $('stripReq').textContent = plural(n, 'request') + ' waiting';
}

function renderAccess(force) {
  const d = OAUTH;
  if (!d) return;
  if (force) oauthKey = JSON.stringify(d);
  const s = accessSummary(d);
  $('accessStateIcon').className = 'state-icon ' + s.tone;
  $('accessStateIcon').textContent = s.icon;
  $('accessStateText').textContent = s.text;
  $('accessStateSub').textContent = s.sub || '';
  renderAccessNotices(d);
  renderRequests(d);
  const guide = renderSetup(d);
  renderSignin(d);
  renderProviders(d, guide);
  renderApps(d, guide);
  renderPeople(d, guide);
  renderToken();
  renderFirewall(d);
  renderDanger(d);
}

function renderAccessNotices(d) {
  const out = [];
  const run = d.running;
  if (run && run.misconfigured) out.push(el('div', { class: 'notice notice-bad' }, el('b', { text: 'Sign-in is not working: ' }), run.misconfigured));
  if (d.pending_error) out.push(el('div', { class: 'notice notice-bad' }, el('b', { text: 'The settings saved from this page could not be read: ' }), String(d.pending_error), ' — use Reset at the bottom of this page, or fix the file.'));
  if (d.persist_error) out.push(el('div', { class: 'notice notice-bad' }, d.persist_error));
  setKids($('accessNotices'), out);
}

// Requests
function renderRequests(d) {
  const apps = (d.requests && d.requests.apps) || [];
  const n = apps.length;
  const card = $('requestsCard');
  const hasMsg = $('reqResult').textContent !== '';
  card.hidden = n === 0 && !hasMsg;
  $('reqCount').textContent = n || '';
  $('reqCount').hidden = n === 0;
  const hidden = Number((d.requests && d.requests.apps_hidden) || 0);
  $('reqHidden').hidden = hidden === 0;
  $('reqHidden').textContent = hidden
    ? `${plural(hidden, 'more request')} ${hidden === 1 ? 'is' : 'are'} not shown because the list is full. Clear the list and connect your app again — or add its address by hand under AI apps.`
    : '';
  $('reqClear').hidden = !(n >= 2 || hidden > 0);
  if (hidden > 0) card.hidden = false;
  const rows = [];
  for (const a of apps) {
    const k = 'req-app:' + a.redirect_uri;
    const label = appLabel(a);
    const oneClick = a.one_click !== false; // absent on older servers = allowed
    rows.push(el('li', { class: 'row' },
      el('div', { class: 'row-main' },
        el('div', { class: 'row-title' }, el('span', { class: 'plain', text: 'An app wants to connect — returns to ' }), label),
        el('div', { class: 'row-meta' },
          a.client_name ? el('span', { text: 'Calls itself “' + a.client_name + '”' }) : el('span', { text: 'No name given' }),
          el('span', { text: 'last tried ' + ago(a.last_seen) + (a.count > 1 ? ` · ${a.count} attempts` : '') })),
        label !== a.redirect_uri ? details(k, 'Show full address', el('div', { class: 'uri', text: a.redirect_uri })) : null),
      el('div', { class: 'row-actions' },
        el('button', { type: 'button', class: 'btn', text: 'Dismiss', onclick: () => dismissApp(a) }),
        oneClick ? el('button', { type: 'button', class: 'btn primary', text: 'Allow', onclick: () => allowApp(a) }) : null)));
  }
  setKids($('reqList'), rows);
}
// A <details> whose open state survives re-renders.
function details(key, summary, ...body) {
  const d = el('details', { class: 'mini-details' }, el('summary', { text: summary }), ...body);
  d.open = openDetails.has(key);
  d.addEventListener('toggle', () => { if (d.open) openDetails.add(key); else openDetails.delete(key); });
  return d;
}
async function oauthAction(body) {
  const d = await api('/admin/oauth', body);
  applyOAuth(d);
  renderAccess(true);
  return d;
}
function liveResult(id, d, okText) {
  if (d.persist_error) say(id, 'err', d.persist_error);
  else say(id, 'ok', okText);
}
// "Allow this app?" — shows where sign-in results go. Focus starts on Cancel.
function confirmAllow(uri, extra) {
  let host = null;
  try { const u = new URL(uri); if (u.protocol === 'https:') host = u.host; } catch (_) { /* not a URL */ }
  return confirmDialog({
    title: 'Allow this app?',
    confirm: 'Allow',
    nodes: [
      el('div', { class: 'dlg-host', text: host || uri }),
      host ? el('div', { class: 'dlg-uri', text: uri }) : null,
      el('p', { text: 'Sign-in results will be sent to this address. The name an app gives itself proves nothing — check the address; its END shows who owns it.' }),
      extra ? el('p', { class: 'warn-text', text: extra }) : null,
    ],
  });
}
async function allowApp(a) {
  if (!await confirmAllow(a.redirect_uri)) return;
  try {
    const d = await oauthAction({ action: 'allow_app', redirect_uri: a.redirect_uri });
    flashKey = 'app:' + a.redirect_uri;
    liveResult('reqResult', d, `Allowed ${appLabel(a)} — it is now under AI apps. Try connecting again from your AI app.`);
    renderAccess(true);
  } catch (e) { say('reqResult', 'err', errText(e)); renderRequests(OAUTH); }
}
$('reqClear').addEventListener('click', async () => {
  try { await oauthAction({ action: 'clear_app_requests' }); say('reqResult', 'info', 'List cleared. Connect your app again to bring its request back.', 8000); renderRequests(OAUTH); }
  catch (e) { say('reqResult', 'err', errText(e)); }
});
async function dismissApp(a) {
  try { await oauthAction({ action: 'dismiss_app', redirect_uri: a.redirect_uri }); say('reqResult', 'info', 'Dismissed. If the app tries again, it shows up here again.', 6000); renderRequests(OAUTH); }
  catch (e) { say('reqResult', 'err', errText(e)); renderRequests(OAUTH); }
}
async function dismissPerson(p) {
  try { await oauthAction({ action: 'dismiss_person', ref: p.ref }); say('personResult', 'info', 'Removed from the list.', 6000); }
  catch (e) { say('personResult', 'err', errText(e)); }
}

// First-run guide. Returns true while it is shown.
function renderSetup(d) {
  const card = $('setupCard');
  const run = d.running;
  const next = staged(d);
  const access = d.access || { allowed_redirect_uris: [], identities: [] };
  if (!run || next.mode === 'auto_approve' || store('hideGuide') === '1') { card.hidden = true; return false; }
  const issuerSet = !!(next.issuer || '').trim();
  const hasProvider = (next.providers || []).some(p => p.enabled);
  const fullRunning = run.mode === 'full';
  const fullStaged = next.mode === 'full';
  const appOk = (access.allowed_redirect_uris || []).length > 0 || (d.clients || []).length > 0;
  const personOk = (access.identities || []).length > 0;
  const done = [issuerSet, hasProvider, fullRunning, appOk, personOk];
  if (done.every(Boolean)) { card.hidden = true; return false; }
  card.hidden = false;
  const current = done.indexOf(false);
  const mcpUrl = issuerSet ? next.issuer.replace(/\/+$/, '') + '/mcp' : '';
  const steps = [
    { title: 'Set the public address', desc: 'The https address of this server that AI apps use.',
      action: issuerSet ? null : ['Set address', () => { $('issuerInput').focus(); $('issuerBlock').scrollIntoView({ block: 'center', behavior: 'smooth' }); }] },
    { title: 'Add a sign-in provider', desc: 'The service people sign in with — for example your work or personal account.',
      action: hasProvider ? null : ['Add provider', () => openProviderForm('add')] },
    { title: 'Choose “Sign-in required” and restart', desc: fullStaged && !fullRunning ? 'Chosen — restart the server to switch it on.' : 'Switches on sign-in for remote apps.',
      action: fullRunning ? null : (fullStaged ? ['Restart now', () => serverAction('restart')] : ['Turn on', () => setMode('full', 'setupResult')]) },
    { title: 'Connect from your AI app and allow it under Requests', desc: mcpUrl ? null : 'Add this server to your AI app using its address followed by /mcp. The first try is refused and shows up under Requests above.',
      extra: mcpUrl ? el('div', { class: 'help' }, 'In your AI app, add this server as ', el('code', { text: mcpUrl }), '. The first try is refused and shows up under Requests above — click Allow, then connect again.') : null },
    { title: 'Invite yourself and sign in', desc: 'Click Invite, open the invite link in this browser and follow the page, then connect from your AI app and sign in. You will be shown the account before it is added.',
      action: personOk ? null : ['Invite', () => { $('peopleCard').hidden = false; $('peopleCard').scrollIntoView({ block: 'center', behavior: 'smooth' }); const b = $('inviteCreate'); if (!b.disabled) b.focus(); }] },
  ];
  setKids($('setupSteps'), steps.map((st, i) => el('li', { class: 'step' + (done[i] ? ' done' : '') + (i === current ? ' current' : '') },
    el('span', { class: 'step-num', 'aria-hidden': 'true', text: done[i] ? '✓' : String(i + 1) }),
    el('div', { class: 'step-body' },
      el('span', { class: 'step-title' }, st.title, done[i] ? el('span', { class: 'sr-only', text: ' (done)' }) : null),
      st.desc && !done[i] ? el('span', { class: 'help', text: st.desc }) : null,
      !done[i] ? st.extra : null),
    st.action && i === current ? el('div', { class: 'step-action' }, el('button', { type: 'button', class: 'btn primary', text: st.action[0], onclick: st.action[1] })) : null)));
  return true;
}
$('setupHide').addEventListener('click', () => { store('hideGuide', '1'); renderAccess(true); });

// Sign-in mode + public address
function renderSignin(d) {
  const run = d.running;
  const next = staged(d);
  document.querySelectorAll('input[name="oauthMode"]').forEach(r => { r.checked = r.value === next.mode; r.disabled = !run; });
  document.querySelectorAll('.choice-tag').forEach(t => {
    const m = t.dataset.tag;
    t.className = 'choice-tag';
    t.textContent = '';
    if (!run) return;
    if (d.pending && next.mode !== run.mode) {
      if (m === run.mode) { t.textContent = 'Running now'; t.classList.add('now'); }
      if (m === next.mode) { t.textContent = 'After restart'; t.classList.add('next'); }
    } else if (m === run.mode) { t.textContent = 'Running now'; t.classList.add('now'); }
  });
  const warn = $('noAuthWarn');
  if (run && next.mode !== 'full' && !d.static_auth_enabled) {
    warn.hidden = false;
    warn.textContent = (next.mode === 'auto_approve' ? 'With this choice' : 'With sign-in off and no access token')
      + ', the server has no authentication: anyone who can reach its address can read'
      + (READ_ONLY ? '' : ' and change') + ' your files. Only your network or firewall protects it.';
  } else warn.hidden = true;
  const inp = $('issuerInput');
  if (document.activeElement !== inp && !inp.dataset.dirty) inp.value = next.issuer || '';
  inp.disabled = !run;
  $('issuerSave').disabled = !run;
}
document.querySelectorAll('input[name="oauthMode"]').forEach(r => r.addEventListener('change', () => setMode(r.value, 'modeResult')));
async function setMode(mode, resultId) {
  const d = OAUTH;
  if (!d || !d.running) return;
  const next = staged(d);
  const revert = () => renderSignin(OAUTH);
  if (mode === next.mode) return;
  if (mode === 'full') {
    if (!(next.issuer || '').trim()) { say(resultId, 'err', 'Set the public address first (below), then choose this again.'); revert(); return; }
    if (!(next.providers || []).some(p => p.enabled)) { say(resultId, 'err', 'Add a sign-in provider first, then choose this again.'); revert(); return; }
  }
  if (mode !== 'full' && !d.static_auth_enabled) {
    const ok = await confirmDialog({
      title: mode === 'auto_approve' ? 'Let any app in without sign-in?' : 'Turn sign-in off?',
      body: 'After the restart the server has no authentication: anyone who can reach its address can use it. Only do this if a firewall already limits who can reach it.',
      confirm: 'Continue', danger: true,
    });
    if (!ok) { revert(); return; }
  } else if (mode === 'auto_approve') {
    const ok = await confirmDialog({ title: 'Let any app in without sign-in?', body: 'Any app that reaches this address is let in without anyone signing in.', confirm: 'Continue', danger: true });
    if (!ok) { revert(); return; }
  }
  try {
    const r = await oauthAction({ action: 'set_mode', mode });
    say(resultId, r.restart_required ? 'staged' : 'ok', r.restart_required ? `Saved: “${MODE_LABEL[mode]}” — restart to apply.` : 'Saved — this is what is running now.');
    if (r.warning) say(resultId, 'err', r.warning);
  } catch (e) { say(resultId, 'err', errText(e)); revert(); }
}
$('issuerInput').addEventListener('input', () => { $('issuerInput').dataset.dirty = '1'; });
$('issuerInput').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); saveIssuer(); } });
$('issuerSave').addEventListener('click', saveIssuer);
async function saveIssuer() {
  const v = $('issuerInput').value.trim().replace(/\/mcp\/?$/i, '');
  try {
    const r = await oauthAction({ action: 'set_issuer', issuer: v });
    delete $('issuerInput').dataset.dirty;
    $('issuerInput').value = staged(r).issuer || '';
    say('issuerResult', r.restart_required ? 'staged' : 'ok', r.restart_required ? 'Saved — restart to apply.' : 'Saved.');
    if (r.warning) say('issuerResult', 'err', r.warning);
  } catch (e) { say('issuerResult', 'err', errText(e)); }
}

// Sign-in providers
function providerRows(d) {
  const run = (d.running && d.running.providers) || [];
  const next = staged(d).providers || [];
  const byId = Object.fromEntries(run.map(p => [p.id, p]));
  const fields = ['kind', 'name', 'issuer', 'base_url', 'api_url', 'client_id', 'enabled'];
  const rows = next.map(p => {
    const r = byId[p.id];
    return { p, run: r, change: !r ? 'added' : fields.some(f => (p[f] || '') !== (r[f] || '')) ? 'changed' : null };
  });
  for (const r of run) if (!next.some(p => p.id === r.id)) rows.push({ p: r, run: r, change: 'removed' });
  return rows;
}
function providerStatus(row, d) {
  // `blocked`: a running provider already refuses sign-ins because the staged
  // settings turn it off or remove it (newer servers only).
  const blocked = !!(row.run && row.run.blocked);
  const reason = row.run && typeof row.run.blocked_reason === 'string' ? row.run.blocked_reason.trim() : '';
  if (blocked && reason) {
    // Newer servers say why (turned off / removed / changed — restart to apply).
    return ['warn', 'Sign-ins refused now: ' + reason + (/restart/i.test(reason) ? '' : ' — a restart finishes it')];
  }
  if (row.change === 'removed') return ['warn', blocked ? 'Removed — sign-ins already refused; restart to finish removing' : 'Removed — stops working after a restart'];
  if (blocked) return ['warn', 'Turned off — sign-ins already refused; restart to finish'];
  if (row.change === 'added') return ['warn', 'New — starts working after a restart'];
  if (row.change === 'changed') return ['warn', 'Changed — applies after a restart'];
  if (!row.p.enabled) return ['idle', 'Turned off'];
  const st = (row.run && row.run.status) || 'unchecked';
  if (d.running.mode !== 'full') return ['idle', 'Not in use while sign-in is off'];
  if (st === 'ready') return ['ok', 'Ready'];
  if (st.startsWith('error')) return ['bad', 'Problem: ' + st.replace(/^error:\s*/, '')];
  return ['idle', 'Not checked yet — it is checked at the first sign-in'];
}
function renderProviders(d, guide) {
  const rows = providerRows(d);
  const identities = (d.access && d.access.identities) || [];
  $('providersCard').hidden = guide && rows.length === 0 && providerFormMode === null;
  setKids($('provList'), rows.map(row => {
    const p = row.p;
    const [tone, text] = providerStatus(row, d);
    const t = testResults[p.id];
    const removed = row.change === 'removed';
    const sw = el('input', { type: 'checkbox', role: 'switch', checked: !!p.enabled, disabled: removed, 'aria-label': 'Use ' + (p.name || p.id) });
    sw.addEventListener('change', () => toggleProvider(p, sw));
    const nPeople = identities.filter(i => i.provider === p.id).length;
    return el('li', { class: 'row' },
      el('div', { class: 'row-main' },
        el('div', { class: 'row-title' + (removed ? ' struck' : '') }, p.name || p.id),
        el('div', { class: 'row-meta' },
          el('span', { class: 'status ' + tone }, el('span', { class: 'dot ' + tone }), text),
          el('span', { text: kindLabel(p.kind) }),
          el('span', { text: plural(nPeople, 'person', 'people') + ' allowed' })),
        removed ? null : details('cb:' + p.id, 'Address to register at the provider',
          p.callback_url
            ? el('div', { class: 'copy-row' }, el('code', { text: p.callback_url }), copyBtn(p.callback_url))
            : el('div', { class: 'help', text: 'Save the public address first — this address is built from it.' })),
        t ? el('div', { class: 'result ' + (t.ok ? 'ok' : 'err'), text: (t.ok ? 'Test passed: ' : 'Test failed: ') + (t.detail || '') }) : null),
      removed ? null : el('div', { class: 'row-actions' },
        el('label', { class: 'row-switch' }, sw, el('span', { class: 'switch', 'aria-hidden': 'true' }), el('span', { text: p.enabled ? 'On' : 'Off' })),
        el('button', { type: 'button', class: 'btn sm', text: 'Test', onclick: e => testProvider(p, e.currentTarget) }),
        el('button', { type: 'button', class: 'btn sm', text: 'Edit', onclick: () => openProviderForm(p.id) }),
        el('button', { type: 'button', class: 'btn sm danger', text: 'Remove', onclick: () => removeProvider(p, nPeople, !!row.run) })));
  }));
  if (!rows.length && providerFormMode === null) {
    $('provList').hidden = false;
    setKids($('provList'), [el('li', { class: 'row' }, el('p', { class: 'empty', text: 'No sign-in providers yet. Add the service you and others will sign in with.' }))]);
  }
  $('provAdd').hidden = providerFormMode !== null;
}
function copyBtn(text) { return el('button', { type: 'button', class: 'btn sm', text: 'Copy', onclick: e => copyText(text, e.currentTarget) }); }
async function toggleProvider(p, sw) {
  try {
    const r = await oauthAction({ action: 'put_provider', id: p.id, enabled: sw.checked });
    const name = p.name || p.id;
    const nowBlocked = isBlocked(r, p.id);
    say('provResult', r.restart_required ? 'staged' : 'ok', !sw.checked && nowBlocked
      ? `${name} turned off — sign-ins through it are refused now; a restart finishes it.`
      : `${name} turned ${sw.checked ? 'on' : 'off'} — ` + (r.restart_required ? 'restart to apply.' : 'no restart needed.'));
    if (r.warning) say('provResult', 'err', r.warning);
  } catch (e) { sw.checked = !sw.checked; say('provResult', 'err', errText(e)); }
}
function isBlocked(d, id) { return !!((d.running && d.running.providers) || []).find(x => x.id === id && x.blocked); }
async function testProvider(p, btn) {
  btn.disabled = true; btn.textContent = 'Testing…';
  try {
    const r = await api('/admin/oauth', { action: 'test_provider', id: p.id });
    testResults[p.id] = r.test || { ok: false, detail: 'no result' };
    applyOAuth(r);
  } catch (e) { testResults[p.id] = { ok: false, detail: errText(e) }; }
  renderAccess(true);
}
async function removeProvider(p, nPeople, running) {
  const ok = await confirmDialog({
    title: `Remove ${p.name || p.id}?`, danger: true, confirm: 'Remove',
    body: (running ? `Sign-ins with ${p.name || p.id} are refused from now on; a restart finishes removing it.` : `${p.name || p.id} is removed from the settings.`)
      + (nPeople ? `\n\n${plural(nPeople, 'person', 'people')} allowed through it ${nPeople === 1 ? 'is' : 'are'} removed from People right away.` : ''),
  });
  if (!ok) return;
  try {
    const r = await oauthAction({ action: 'delete_provider', id: p.id });
    delete testResults[p.id];
    const n = r.removed_identities || 0;
    say('provResult', 'staged', (isBlocked(r, p.id) ? 'Removed — sign-ins through it are refused now; a restart finishes it.' : 'Removed — restart to apply.') + (n ? ` ${plural(n, 'person', 'people')} removed from People.` : ''));
  } catch (e) { say('provResult', 'err', errText(e)); }
}

// Provider form (add / edit), driven by the API's presets.
function presets() { return (OAUTH && OAUTH.presets) || []; }
function openProviderForm(mode) {
  providerFormMode = mode;
  const f = $('provForm');
  clearSay('pfResult');
  f.reset();
  const editing = mode !== 'add';
  const p = editing ? (staged(OAUTH).providers || []).find(x => x.id === mode) : null;
  $('provFormTitle').textContent = editing ? `Edit ${p ? (p.name || p.id) : mode}` : 'Add a sign-in provider';
  $('pfPresetField').hidden = editing;
  $('pfKindField').hidden = !editing;
  $('pfId').readOnly = editing;
  if (!editing) {
    setKids($('pfPreset'), presets().map((x, i) => el('option', { value: String(i), text: x.label })));
    const used = new Set((staged(OAUTH).providers || []).map(x => x.id));
    const first = presets().findIndex(x => !x.id || !used.has(x.id));
    $('pfPreset').value = String(Math.max(0, first));
    applyPreset();
    $('pfSecret').placeholder = '';
  } else if (p) {
    f.dataset.kind = p.kind;
    $('pfKindText').textContent = kindLabel(p.kind);
    $('pfName').value = p.name || '';
    $('pfId').value = p.id;
    $('pfIssuer').value = p.issuer || '';
    $('pfBaseUrl').value = p.base_url || '';
    $('pfApiUrl').value = p.api_url || '';
    $('pfClientId').value = p.client_id || '';
    $('pfSecret').placeholder = p.client_secret_set ? 'Saved — leave blank to keep' : 'Paste the client secret';
  }
  syncKindFields();
  f.hidden = false;
  $('providersCard').hidden = false;
  $('provAdd').hidden = true;
  f.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  (editing ? $('pfName') : $('pfPreset')).focus();
}
function applyPreset() {
  const x = presets()[parseInt($('pfPreset').value, 10)] || { kind: 'oidc' };
  const f = $('provForm');
  clearSay('pfResult');
  f.dataset.kind = x.kind;
  $('pfName').value = x.name || '';
  $('pfId').value = x.id || '';
  $('pfIssuer').value = x.issuer || '';
  $('pfBaseUrl').value = x.base_url || '';
  $('pfApiUrl').value = x.api_url || '';
  syncKindFields();
}
function syncKindFields() {
  const kind = $('provForm').dataset.kind;
  $('pfIssuerField').hidden = kind !== 'oidc';
  $('pfAdvanced').hidden = kind === 'oidc';
  updateCallbackPreview();
}
function updateCallbackPreview() {
  const issuer = OAUTH ? (staged(OAUTH).issuer || '').trim().replace(/\/+$/, '') : '';
  const id = $('pfId').value.trim();
  let text, ok = false;
  if (!issuer) text = 'Save the public address first — this address is built from it.';
  else if (!/^[a-z0-9-]{1,32}$/.test(id)) text = 'Choose a short name first.';
  else { text = issuer + '/oauth/' + id + '/callback'; ok = true; }
  $('pfCallback').textContent = text;
  $('pfCallbackCopy').hidden = !ok;
}
function closeProviderForm() {
  providerFormMode = null;
  $('provForm').hidden = true;
  $('provAdd').hidden = false;
  clearSay('pfResult');
  if (OAUTH) renderAccess(true);
}
$('provAdd').addEventListener('click', () => openProviderForm('add'));
$('pfPreset').addEventListener('change', applyPreset);
$('pfId').addEventListener('input', updateCallbackPreview);
$('pfCancel').addEventListener('click', closeProviderForm);
$('pfCallbackCopy').addEventListener('click', e => copyText($('pfCallback').textContent, e.currentTarget));
$('provForm').addEventListener('submit', async e => {
  e.preventDefault();
  const kind = $('provForm').dataset.kind;
  const id = $('pfId').value.trim();
  if (!/^[a-z0-9-]{1,32}$/.test(id)) { say('pfResult', 'err', 'The short name must be 1–32 lowercase letters, numbers or dashes.'); $('pfId').focus(); return; }
  const body = { action: 'put_provider', id, kind, name: $('pfName').value.trim(), client_id: $('pfClientId').value.trim() };
  const secret = $('pfSecret').value;
  if (secret) body.client_secret = secret;
  if (kind === 'oidc') body.issuer = $('pfIssuer').value.trim();
  else { body.base_url = $('pfBaseUrl').value.trim(); body.api_url = $('pfApiUrl').value.trim(); }
  const adding = providerFormMode === 'add';
  if (adding && (staged(OAUTH).providers || []).some(p => p.id === id)) { say('pfResult', 'err', `There is already a provider called “${id}”. Choose another short name.`); return; }
  try {
    const r = await oauthAction(body);
    $('pfSecret').value = '';
    closeProviderForm();
    say('provResult', 'staged', (adding ? 'Provider added' : 'Provider saved') + ' — restart to apply.');
    if (r.warning && r.running && r.running.mode === 'full') say('provResult', 'err', r.warning);
  } catch (err) { say('pfResult', 'err', errText(err)); }
});

// AI apps
function renderApps(d, guide) {
  const access = d.access || { allowed_redirect_uris: [] };
  const uris = access.allowed_redirect_uris || [];
  const clients = d.clients || [];
  $('appsCard').hidden = guide && uris.length === 0 && clients.length === 0 && $('appAddForm').hidden
    && $('appHandForm').hidden && $('appHandReveal').hidden && !$('appResult').textContent;
  const rows = uris.map(u => {
    const r = el('li', { class: 'row' + (flashKey === 'app:' + u ? ' flash' : '') },
      el('div', { class: 'row-main' },
        el('div', { class: 'row-title', text: targetOf(u) }),
        targetOf(u) !== u ? el('div', { class: 'uri', text: u }) : el('div', { class: 'row-meta', text: 'An app on a computer (not a website)' })),
      el('div', { class: 'row-actions' }, el('button', { type: 'button', class: 'btn sm danger', text: 'Remove', onclick: () => removeApp(u) })));
    return r;
  });
  if (!uris.length) rows.push(el('li', { class: 'row' }, el('p', { class: 'empty', text: 'No apps allowed yet. When an app tries to connect, it shows up under Requests at the top of this page.' })));
  setKids($('appList'), rows);
  $('loopbackSwitch').checked = !!access.allow_loopback_redirects;
  $('loopbackSwitch').disabled = !d.running;
  $('clientCount').textContent = clients.length;
  setKids($('clientList'), clients.length ? clients.map(c => el('li', { class: 'row' },
    el('div', { class: 'row-main' },
      el('div', { class: 'row-title', text: c.name || 'Unnamed app' }),
      el('div', { class: 'row-meta' },
        c.manual ? el('span', { class: 'tag', title: 'Has a client ID and secret made on this page', text: 'added by hand' }) : null,
        (c.redirect_targets || []).length ? el('span', { text: 'returns to ' + c.redirect_targets.join(', ') }) : null,
        el('span', { text: (c.manual ? 'added ' : 'registered ') + fmtDate(c.created_at) }),
        el('span', { text: plural(c.active_sessions || 0, 'active session') }))),
    el('div', { class: 'row-actions' }, el('button', { type: 'button', class: 'btn sm danger', text: c.manual ? 'Remove' : 'Disconnect', onclick: () => removeClient(c) }))))
    : [el('li', { class: 'row' }, el('p', { class: 'empty', text: d.running && d.running.mode === 'full' ? 'No app has connected yet.' : 'Apps register here once “Sign-in required” is running.' }))]);
  if (flashKey && flashKey.startsWith('app:')) flashKey = null;
}
async function removeApp(u) {
  const ok = await confirmDialog({ title: `Remove ${targetOf(u)}?`, body: 'The app is cut off right away: its sessions stop working now, and it can no longer connect until you allow it again.', confirm: 'Remove', danger: true });
  if (!ok) return;
  try { const d = await oauthAction({ action: 'remove_app', redirect_uri: u }); liveResult('appResult', d, 'Removed — applied.'); }
  catch (e) { say('appResult', 'err', errText(e)); }
}
async function removeClient(c) {
  const ok = c.manual
    ? await confirmDialog({ title: `Remove ${c.name || 'this app'}?`, body: 'Its client ID and secret stop working now, and its sessions end. To connect it again, add it again and type the new client ID and secret into the AI service. Its redirect address stays on the allowed list; remove it under AI apps if nothing else uses it.', confirm: 'Remove', danger: true })
    : await confirmDialog({ title: `Disconnect ${c.name || 'this app'}?`, body: 'This connection ends now. The app can connect again later — to block it for good, remove it from the AI apps list above.', confirm: 'Disconnect', danger: true });
  if (!ok) return;
  try {
    const d = await oauthAction({ action: 'remove_client', client_id: c.client_id });
    liveResult('appResult', d, c.manual ? 'Removed — applied. Its client ID and secret no longer work.' : 'Disconnected — applied. The app can connect again; remove it from AI apps to block it.');
  } catch (e) { say('appResult', 'err', errText(e)); }
}
$('loopbackSwitch').addEventListener('change', async () => {
  const sw = $('loopbackSwitch');
  try { const d = await oauthAction({ action: 'set_loopback', allow: sw.checked }); liveResult('appResult', d, (sw.checked ? 'Apps on this computer are allowed' : 'Apps on this computer are no longer allowed') + ' — applied.'); }
  catch (e) { sw.checked = !sw.checked; say('appResult', 'err', errText(e)); }
});
function closeAppAddForm() { $('appAddForm').hidden = true; $('appAddToggle').hidden = false; $('appAddUri').value = ''; clearSay('appAddResult'); }
$('appAddToggle').addEventListener('click', () => { $('appAddForm').hidden = false; $('appAddToggle').hidden = true; clearSay('appAddResult'); $('appAddUri').focus(); });
$('appAddCancel').addEventListener('click', closeAppAddForm);
$('appAddForm').addEventListener('submit', async e => {
  e.preventDefault();
  const u = $('appAddUri').value.trim();
  if (!u) { say('appAddResult', 'err', 'Enter the app’s address.'); $('appAddUri').focus(); return; }
  const ok = await confirmAllow(u, /^https:\/\//i.test(u) ? null
    : 'This is not an https:// address: it opens an app on a computer rather than a website — only add it if you know the app.');
  if (!ok) return;
  try {
    const d = await oauthAction({ action: 'allow_app', redirect_uri: u, manual: true });
    flashKey = 'app:' + u;
    closeAppAddForm();
    liveResult('appResult', d, 'App added — applied.');
    renderAccess(true);
  } catch (err) { say('appAddResult', 'err', errText(err)); }
});

// An app with a client ID and secret (for an AI service that asks for them in
// its own settings). The secret comes in ONE answer and is shown once, in
// #appHandReveal only: it is kept out of OAUTH, never stored in the browser,
// and the box (clearAppHandReveal) is emptied when another tab of the
// dashboard is shown (onTabShown) and on `pagehide` (leaving or reloading
// the page).
function closeAppHandForm() {
  $('appHandForm').hidden = true; $('appHandToggle').hidden = false;
  $('appHandName').value = ''; $('appHandUri').value = ''; clearSay('appHandResult');
}
function clearAppHandReveal() { setKids($('appHandReveal'), []); $('appHandReveal').hidden = true; }
function showAppHandReveal(a) {
  const field = (label, value) => el('div', { class: 'reveal-field' },
    el('span', { class: 'field-label', text: label }),
    el('div', { class: 'copy-row' }, el('code', { class: 'mono', text: value }), copyBtn(value)));
  setKids($('appHandReveal'), [
    el('div', { class: 'row-title', text: 'Type these into the AI service' + (a.name ? ' — ' + a.name : '') }),
    field('Client ID', a.client_id),
    el('div', { class: 'reveal-field' },
      el('span', { class: 'field-label', text: 'Client secret' }),
      el('div', { class: 'token-box' }, el('code', { class: 'mono', text: a.client_secret }), copyBtn(a.client_secret)),
      el('p', { class: 'help warn-text', text: 'Shown once: copy it now. It cannot be shown again — if it is lost, remove the app under Connected apps and add it again.' })),
    field('Authorization URL', a.authorization_url),
    field('Token URL', a.token_url),
    el('ul', { class: 'help hints' },
      el('li', { text: 'If the AI service offers PKCE (often a checkbox), tick it.' }),
      el('li', { text: 'The service may send the secret either way (in the header or in the form): both work.' })),
    el('div', { class: 'actions' }, el('button', { type: 'button', class: 'btn', text: 'Done — hide the secret', onclick: clearAppHandReveal })),
  ]);
  $('appHandReveal').hidden = false;
}
$('appHandToggle').addEventListener('click', () => {
  clearAppHandReveal();
  $('appHandForm').hidden = false; $('appHandToggle').hidden = true; clearSay('appHandResult'); $('appHandName').focus();
});
$('appHandCancel').addEventListener('click', closeAppHandForm);
$('appHandForm').addEventListener('submit', async e => {
  e.preventDefault();
  const name = $('appHandName').value.trim();
  const u = $('appHandUri').value.trim();
  if (!name) { say('appHandResult', 'err', 'Enter a name for the app.'); $('appHandName').focus(); return; }
  if (!/^https:\/\//.test(u)) { say('appHandResult', 'err', 'Enter the redirect address the AI service shows; it starts with https://.'); $('appHandUri').focus(); return; }
  if (!await confirmAllow(u)) return;
  try {
    const d = await api('/admin/oauth', { action: 'add_app_by_hand', name, redirect_uri: u });
    const added = d.added_app;
    delete d.added_app; // the secret stays out of the page's copy of the settings
    applyOAuth(d);
    flashKey = 'app:' + u;
    closeAppHandForm();
    renderAccess(true);
    if (added) showAppHandReveal(added);
    liveResult('appResult', d, 'App added — applied. Copy its client ID and secret below now.');
  } catch (err) {
    say('appHandResult', 'err', errText(err));
    // The server may have changed something before it failed (it allows the
    // redirect address first): show the list as it is now.
    loadOAuth();
  }
});
window.addEventListener('pagehide', clearAppHandReveal);

// People
function renderPeople(d, guide) {
  const ids = (d.access && d.access.identities) || [];
  const attempts = (d.requests && d.requests.people) || [];
  const invites = Array.isArray(d.invites) ? d.invites : null; // null = server without invites
  const fullRunning = !!(d.running && d.running.mode === 'full');
  $('peopleCard').hidden = guide && !fullRunning && ids.length === 0 && attempts.length === 0 && !(invites && invites.length)
    && $('personAddForm').hidden && !$('personResult').textContent;
  const rows = ids.map(i => {
    const name = i.label || i.email || 'Unnamed account';
    return el('li', { class: 'row' + (flashKey === 'person:' + i.provider + ':' + (i.label || i.email || '') ? ' flash' : '') },
      el('div', { class: 'row-main' },
        el('div', { class: 'row-title', text: name }),
        el('div', { class: 'row-meta' },
          isNew(i.added_at) ? el('span', { class: 'tag new', title: 'Added in the last 24 hours — check you expected it', text: 'new' }) : null,
          i.email && i.email !== name ? el('span', { text: i.email }) : null,
          el('span', { text: 'signs in with ' + providerName(i.provider) }),
          i.pinned
            ? el('span', { class: 'tag', title: 'Matched to this exact account at the provider', text: 'pinned account' })
            : el('span', { class: 'tag', title: 'Anyone whose email the provider has verified as this address', text: 'by email' }),
          VIA_LABEL[i.via] || i.added_at ? el('span', { text: [VIA_LABEL[i.via], i.added_at ? fmtDate(i.added_at) : ''].filter(Boolean).join(' ') }) : null,
          i.pinned && i.issuer_display ? el('span', { class: 'muted-detail', text: i.issuer_display }) : null)),
      el('div', { class: 'row-actions' }, el('button', { type: 'button', class: 'btn sm danger', text: 'Remove', onclick: () => removePerson(i, name) })));
  });
  if (!ids.length) rows.push(el('li', { class: 'row' }, el('p', { class: 'empty', text: 'No one is allowed yet. Use Invite below, or Add by email.' })));
  setKids($('personList'), rows);
  if (flashKey && flashKey.startsWith('person:')) flashKey = null;
  const provs = staged(d).providers || [];
  const sel = $('paProvider'), keep = sel.value;
  setKids(sel, provs.map(p => el('option', { value: p.id, text: p.name || p.id })));
  if (provs.some(p => p.id === keep)) sel.value = keep;
  $('personAddToggle').hidden = !$('personAddForm').hidden || provs.length === 0;
  renderInvites(d, invites, fullRunning);
  renderAttempts(attempts);
}

// Invite codes (newer servers: `invites` in GET, create_invite / revoke_invite).
const MAX_INVITES = 5;
let freshInvite = null; // code just created, highlighted once
function unixSecs(t) { return t > 1e12 ? Math.round(t / 1000) : t; }
function expiresText(t) {
  const s = unixSecs(t) - Math.round(Date.now() / 1000);
  if (s <= 0) return 'expired';
  if (s < 60) return 'expires in under a minute';
  return 'expires in ' + plural(Math.ceil(s / 60), 'minute');
}
function renderInvites(d, invites, fullRunning) {
  const form = $('inviteForm'), btn = $('inviteCreate'), help = $('inviteHelp');
  if (!invites) {
    btn.disabled = true; $('inviteLabel').disabled = true;
    help.textContent = 'Invites become available after the next server update. Until then, add people by email.';
    setKids($('inviteList'), []);
    return;
  }
  // The server enforces the cap (a new invite beyond it replaces the oldest);
  // the page only explains that, it does not block.
  btn.disabled = !d.running; $('inviteLabel').disabled = btn.disabled;
  help.textContent = 'Creates a one-time invite link, valid for 10 minutes. Open the link in the browser that should be let in and follow the page, then connect from your AI app and sign in. You will be shown the account before it is added. If a sign-in page there already says the account is not on the allowed list, use the link in that same browser, then press Continue on that page.'
    + (invites.length >= MAX_INVITES ? ` You have ${MAX_INVITES} open invites — a new one replaces the oldest.` : '')
    + (fullRunning ? '' : ' Invites work once “Sign-in required” is running.');
  form.hidden = false;
  const base = publicBase(d);
  setKids($('inviteList'), invites.length ? [
    el('li', { class: 'invite-guide', text: 'Open the link yourself, or send it only to the person you are inviting. Anyone who uses it within 10 minutes can sign in once.' }),
    ...invites.map(inv => {
      const url = inviteUrl(inv, base);
      let origin = base;
      try { if (url) origin = new URL(url).origin; } catch (_) { /* keep base */ }
      return el('li', { class: 'row invite-row' + (freshInvite === inv.code ? ' flash' : '') },
        el('div', { class: 'row-main' },
          el('div', { class: 'invite-top' },
            inv.label ? el('span', { class: 'row-title', text: 'For ' + inv.label }) : el('span', { class: 'row-title', text: 'Invite' }),
            el('span', { class: 'tag ' + (inv.claimed ? 'warn' : ''), text: inv.claimed ? 'opened in a browser — waiting for sign-in' : 'waiting to be opened' }),
            inv.claimed ? el('span', { class: 'help', text: 'Not you? Revoke it.' }) : null),
          url ? el('div', { class: 'invite-link' },
            el('code', { class: 'uri-strong', text: url }),
            el('a', { class: 'btn sm primary', href: url, target: '_blank', rel: 'noopener noreferrer', text: 'Open in this browser' }),
            el('button', { type: 'button', class: 'btn sm', text: 'Copy link', onclick: e => copyText(url, e.currentTarget) })) : null,
          el('div', { class: 'help' },
            origin ? ['Signing in on another device? On that device open ', el('code', { text: origin + '/authorize?invite' }), ' and type this code: '] : 'Code: ',
            el('b', { class: 'invite-code-inline', text: inv.code })),
          el('div', { class: 'row-meta' }, el('span', { text: expiresText(inv.expires_at) }))),
        el('div', { class: 'row-actions' },
          el('button', { type: 'button', class: 'btn sm danger', text: 'Revoke', onclick: () => revokeInvite(inv) })));
    })] : []);
  freshInvite = null;
}
// The address AI apps use (what the running server announces).
function publicBase(d) {
  const run = d.running || {};
  const b = String(run.issuer || '').trim().replace(/\/+$/, '');
  return /^https?:\/\//i.test(b) ? b : '';
}
// Newer servers send `url`; otherwise build it from the public address.
function inviteUrl(inv, base) {
  if (inv.url && /^https?:\/\//i.test(inv.url)) return inv.url;
  return base ? `${base}/authorize?invite=${encodeURIComponent(inv.code)}` : '';
}
const VIA_LABEL = { invite: 'added by invite', email: 'added by email', config: 'from the config file' };
function isNew(addedAt) { return !!addedAt && Date.now() / 1000 - unixSecs(addedAt) < 86400; }
$('inviteForm').addEventListener('submit', async e => {
  e.preventDefault();
  const label = $('inviteLabel').value.trim();
  const body = { action: 'create_invite' };
  if (label) body.label = label;
  try {
    const r = await api('/admin/oauth', body);
    const code = (r.invite && r.invite.code) || '';
    freshInvite = code;
    $('inviteLabel').value = '';
    applyOAuth(r); renderAccess(true);
    say('inviteResult', 'ok', 'Invite created — valid for 10 minutes. Open the link in the browser that should be let in and follow the page.', 30000);
  } catch (err) { say('inviteResult', 'err', errText(err)); }
});
async function revokeInvite(inv) {
  try { await oauthAction({ action: 'revoke_invite', code: inv.code }); say('inviteResult', 'ok', 'Invite revoked — the link and code no longer work.'); }
  catch (e) { say('inviteResult', 'err', errText(e)); }
}

// Recent sign-in attempts that were turned away: informational only.
function renderAttempts(attempts) {
  const box = $('attemptsDetails');
  box.hidden = attempts.length === 0;
  $('attemptCount').textContent = attempts.length;
  setKids($('attemptList'), attempts.map(p => {
    const verified = attemptVerified(p);
    const canPrefill = verified && !!p.email;
    return el('li', { class: 'row' },
      el('div', { class: 'row-main' },
        el('div', { class: 'row-title' }, el('span', { class: 'plain', text: p.display || p.email || 'Someone' })),
        el('div', { class: 'row-meta' },
          el('span', { text: 'with ' + providerName(p.provider) + (p.issuer_host ? ' (' + p.issuer_host + ')' : '') }),
          p.email && p.email !== p.display ? el('span', { text: p.email }) : null,
          canPrefill ? el('span', { class: 'tag', text: 'email verified by the provider' })
            : p.email ? el('span', { class: 'tag warn', text: 'email not verified by the provider' }) : null,
          el('span', { text: 'last tried ' + ago(p.last_seen) + (p.count > 1 ? ` · ${p.count} attempts` : '') }))),
      el('div', { class: 'row-actions' },
        canPrefill ? el('button', { type: 'button', class: 'btn sm', text: 'Add by email…', title: 'Fills in the Add by email form — you still press Add', onclick: () => prefillPerson(p) }) : null,
        el('button', { type: 'button', class: 'btn sm', text: 'Dismiss', onclick: () => dismissPerson(p) })));
  }));
}
function prefillPerson(p) {
  $('personAddForm').hidden = false;
  $('personAddToggle').hidden = true;
  if ([...$('paProvider').options].some(o => o.value === p.provider)) $('paProvider').value = p.provider;
  $('paEmail').value = p.email || '';
  $('paLabel').value = '';
  $('personAddForm').scrollIntoView({ block: 'center', behavior: 'smooth' });
  $('paLabel').focus();
  say('paResult', 'info', 'Check the details, then press Add person.', 0);
}
function closePersonAddForm() {
  $('personAddForm').hidden = true; $('personAddToggle').hidden = false;
  $('paEmail').value = ''; $('paLabel').value = '';
  clearSay('paResult');
}
async function removePerson(i, name) {
  const ok = await confirmDialog({ title: `Remove ${name}?`, body: 'They can no longer sign in, and apps they signed in to lose access on their next request.', confirm: 'Remove', danger: true });
  if (!ok) return;
  try { const d = await oauthAction({ action: 'remove_person', key: i.key }); liveResult('personResult', d, 'Removed — applied.'); }
  catch (e) { say('personResult', 'err', errText(e)); }
}
$('personAddToggle').addEventListener('click', () => { $('personAddForm').hidden = false; $('personAddToggle').hidden = true; clearSay('paResult'); $('paEmail').focus(); });
$('personAddCancel').addEventListener('click', closePersonAddForm);
$('personAddForm').addEventListener('submit', async e => {
  e.preventDefault();
  const provider = $('paProvider').value, email = $('paEmail').value.trim(), label = $('paLabel').value.trim();
  if (!provider) { say('paResult', 'err', 'Add a sign-in provider first.'); return; }
  if (!email) { say('paResult', 'err', 'Enter an email address.'); $('paEmail').focus(); return; }
  const body = { action: 'add_person', provider, email };
  if (label) body.label = label;
  try {
    const d = await oauthAction(body);
    flashKey = 'person:' + provider + ':' + (label || email.toLowerCase());
    closePersonAddForm();
    liveResult('personResult', d, 'Added — applied.');
    renderAccess(true);
  } catch (err) { say('paResult', 'err', errText(err)); }
});

// Static bearer token (/admin/auth)
async function loadAuth() {
  try { AUTH = await api('/admin/auth'); renderToken(); } catch (_) { $('tokenStatus').textContent = 'Status unavailable.'; }
}
function renderToken() {
  const a = AUTH;
  if (!a) return;
  const src = a.source === 'sidecar' ? 'set from this page' : a.source === 'config' ? 'from the config file' : '';
  let t = a.enabled ? 'A token is set' + (src ? ' (' + src + ').' : '.') : 'No token is set.';
  if (OAUTH && OAUTH.running && OAUTH.running.mode === 'full' && a.enabled) t += ' Signed-in apps and apps sending this token both work.';
  if (authPending()) t += ' Changed — restart to apply.';
  $('tokenStatus').textContent = t;
  $('tokClear').disabled = !a.enabled && a.source !== 'sidecar';
}
async function authAction(body, okText) {
  try {
    const r = await api('/admin/auth', body);
    // Show a GENERATED token once; one the operator typed is not echoed back.
    if (r.token && body.action === 'generate') { $('tokValue').textContent = r.token; $('tokReveal').hidden = false; } else { $('tokReveal').hidden = true; $('tokValue').textContent = ''; }
    say('tokResult', 'staged', okText, 0);
    await loadAuth();
    renderRestartBar();
  } catch (e) { say('tokResult', 'err', errText(e)); }
}
$('tokGenerate').addEventListener('click', async () => {
  if (AUTH && AUTH.enabled) {
    const ok = await confirmDialog({ title: 'Replace the access token?', body: 'After the restart, apps using the current token stop working until you give them the new one.', confirm: 'Generate new token' });
    if (!ok) return;
  }
  authAction({ action: 'generate' }, 'New token saved — restart to apply, then put it in your app’s Authorization header.');
});
$('tokSetToggle').addEventListener('click', () => { $('tokSetForm').hidden = false; $('tokInput').focus(); });
$('tokSetCancel').addEventListener('click', () => { $('tokSetForm').hidden = true; $('tokInput').value = ''; });
$('tokSetForm').addEventListener('submit', e => {
  e.preventDefault();
  const t = $('tokInput').value.trim();
  if (!t) { say('tokResult', 'err', 'Paste a token first.'); return; }
  $('tokInput').value = ''; $('tokSetForm').hidden = true;
  authAction({ action: 'set', token: t }, 'Token saved — restart to apply.');
});
$('tokClear').addEventListener('click', async () => {
  const noOther = !OAUTH || !OAUTH.running || staged(OAUTH).mode !== 'full';
  const ok = await confirmDialog({
    title: 'Remove the access token?', danger: true, confirm: 'Remove token',
    body: 'Apps that send it stop working after the restart.' + (noOther ? ' Sign-in is not required either, so the server will have no authentication — anyone who can reach its address can use it.' : ''),
  });
  if (ok) authAction({ action: 'clear' }, 'Token removed — restart to apply.');
});
$('tokCopy').addEventListener('click', e => copyText($('tokValue').textContent, e.currentTarget));

// Firewall help
function renderFirewall(d) {
  const paths = d.browser_paths || [];
  setKids($('fwPaths'), paths.length ? paths.map(p => el('li', null, el('code', { text: p }))) : [el('li', { class: 'help', text: 'None at the moment — sign-in is off.' })]);
  const cond = paths.length ? paths.map(p => `path is ${p}`).join('\n  or ') : '(no sign-in paths needed while sign-in is off)';
  $('fwExample').textContent = `Allow from any address when:\n  ${cond}\n\nFor everything else:\n  keep your existing address restrictions`;
}

// Reset and sign-out
function renderDanger(d) {
  const full = !!(d.running && d.running.mode === 'full');
  $('revokeAll').disabled = !full;
  const st = d.stats || { clients: 0, active_sessions: 0 };
  $('revokeHelp').textContent = full
    ? `Ends every app session now (${plural(st.active_sessions || 0, 'active session')}). Apps must sign in again.`
    : 'Only available while “Sign-in required” is running.';
  $('oauthReset').disabled = !d.running;
}
$('revokeAll').addEventListener('click', async () => {
  const ok = await confirmDialog({ title: 'Sign out everyone?', body: 'Every connected app is signed out immediately and has to sign in again. Allowed apps and people stay on their lists.', confirm: 'Sign out everyone', danger: true });
  if (!ok) return;
  try {
    const d = await oauthAction({ action: 'revoke_all' });
    if (d.persist_error) say('dangerResult', 'err', d.persist_error);
    else say('dangerResult', 'ok', `Everyone signed out (${plural(d.revoked_refresh_tokens || 0, 'session')} ended) — applied.`);
  } catch (e) { say('dangerResult', 'err', errText(e)); }
});
$('oauthReset').addEventListener('click', async () => {
  const ok = await confirmDialog({
    title: 'Reset to the config file?', danger: true, confirm: 'Reset',
    body: 'The sign-in settings, apps and people saved from this page are discarded. After a restart the server uses only what is in its config file.'
      + (OAUTH && OAUTH.static_auth_enabled ? '' : ' If the config file does not require sign-in, the server will have no authentication.'),
  });
  if (!ok) return;
  try { await oauthAction({ action: 'reset' }); say('dangerResult', 'staged', 'Reset — restart to apply the config file settings.', 0); }
  catch (e) { say('dangerResult', 'err', errText(e)); }
});

// ══════════════ Tools ══════════════
let TOOLS = null;
const openCats = new Set();
async function loadTools() {
  try { TOOLS = await api('/admin/tools'); renderTools(); } catch (_) { /* keep the last render */ }
}
function renderTools() {
  const data = TOOLS;
  if (!data) return;
  $('roNotice').hidden = !READ_ONLY;
  $('toolSummary').textContent = `${data.enabled_count} of ${data.total_count} tools on`;
  const q = $('toolFilter').value.trim().toLowerCase();
  let shown = 0;
  const cats = (data.categories || []).map(cat => {
    const tools = (cat.tools || []).filter(t => !q || t.name.toLowerCase().includes(q) || (t.description || '').toLowerCase().includes(q)
      || (CATEGORY_LABEL[cat.category] || cat.category).toLowerCase().includes(q));
    if (q && !tools.length) return null;
    shown += tools.length;
    const open = q ? true : openCats.has(cat.category);
    const full = cat.enabled_count === cat.total_count;
    const label = CATEGORY_LABEL[cat.category] || cat.category;
    const sw = el('input', { type: 'checkbox', role: 'switch', checked: full, indeterminate: !full && cat.enabled_count > 0, disabled: READ_ONLY,
      'aria-label': 'All ' + label + ' tools', title: READ_ONLY ? 'Read-only mode' : (full ? 'Turn all off' : 'Turn all on') });
    sw.addEventListener('change', () => toggleTools(full ? 'disable' : 'enable', [cat.category], label));
    const bodyId = 'cat-' + cat.category;
    const expand = el('button', { type: 'button', class: 'cat-expand', 'aria-expanded': open ? 'true' : 'false', 'aria-controls': bodyId },
      el('span', { class: 'chev', 'aria-hidden': 'true', text: '▶' }),
      el('span', { class: 'cat-name', text: label }),
      label !== cat.category ? el('span', { class: 'cat-key', text: cat.category }) : null);
    expand.addEventListener('click', () => {
      if (openCats.has(cat.category)) openCats.delete(cat.category); else openCats.add(cat.category);
      renderTools();
    });
    return el('div', { class: 'cat' },
      el('div', { class: 'cat-head' }, expand,
        el('span', { class: 'cat-count', text: `${cat.enabled_count} of ${cat.total_count} on` }),
        el('label', { class: 'row-switch' }, sw, el('span', { class: 'switch', 'aria-hidden': 'true' }))),
      open ? el('div', { class: 'cat-body', id: bodyId }, tools.map(t => {
        const tsw = el('input', { type: 'checkbox', role: 'switch', checked: !!t.enabled, disabled: READ_ONLY, 'aria-label': t.name });
        tsw.addEventListener('change', () => toggleTools(t.enabled ? 'disable' : 'enable', [t.name], t.name));
        return el('div', { class: 'tool-row' + (t.enabled ? '' : ' off') },
          el('div', { class: 'tool-text' },
            el('span', { class: 'tool-name', text: t.name }),
            t.description ? toolDesc(t) : null),
          el('span', { class: 'tool-state', text: t.enabled ? 'On' : 'Off' }),
          el('label', { class: 'row-switch' }, tsw, el('span', { class: 'switch', 'aria-hidden': 'true' })));
      })) : null);
  }).filter(Boolean);
  setKids($('toolCats'), cats);
  $('toolEmpty').hidden = !(q && shown === 0);
}
// Descriptions wrap to two lines; a long one gets a quiet "Show all" toggle.
const openDescs = new Set();
function toolDesc(t) {
  const long = t.description.length > 150;
  const open = openDescs.has(t.name);
  const d = el('span', { class: 'tool-desc' + (long && !open ? ' clamp' : ''), id: 'desc-' + t.name, text: t.description });
  if (!long) return d;
  const b = el('button', { type: 'button', class: 'link-btn desc-toggle', 'aria-expanded': open ? 'true' : 'false', 'aria-controls': 'desc-' + t.name, text: open ? 'Show less' : 'Show all' });
  b.addEventListener('click', () => {
    if (openDescs.has(t.name)) openDescs.delete(t.name); else openDescs.add(t.name);
    const now = openDescs.has(t.name);
    d.classList.toggle('clamp', !now);
    b.textContent = now ? 'Show less' : 'Show all';
    b.setAttribute('aria-expanded', now ? 'true' : 'false');
  });
  return el('span', { class: 'tool-desc-wrap' }, d, b);
}
async function toggleTools(action, targets, what) {
  try {
    const r = await api('/admin/tools', { action, targets });
    say('toolsResult', r.persisted ? 'ok' : 'info', `${what}: turned ${action === 'enable' ? 'on' : 'off'} — applied.` + (r.persisted ? '' : ' (Not saved: it resets on restart.)'));
  } catch (e) { say('toolsResult', 'err', errText(e)); }
  loadTools();
}
$('toolFilter').addEventListener('input', renderTools);

// ══════════════ Usage ══════════════
let anPerTool = [], anSort = { key: 'calls', dir: -1 }, anLoading = false;
async function loadAnalytics() {
  if (anLoading) return;
  anLoading = true;
  $('anStatus').textContent = 'Loading…';
  try {
    const d = await api('/analytics');
    renderAnalytics(d);
  } catch (e) {
    $('anStatus').textContent = 'Could not load usage: ' + errText(e);
  } finally { anLoading = false; }
}
function periodCard(label, p) {
  if (!p) return el('div', { class: 'period na' }, el('div', { class: 'm-label', text: label }), el('div', { class: 'm-value', text: 'Not recorded' }), el('div', { class: 'm-sub', text: 'Needs file logging' }));
  return el('div', { class: 'period' },
    el('div', { class: 'm-label', text: label }),
    el('div', { class: 'm-value', text: '~' + fmtNum(p.estimated_tokens) + ' tokens' }),
    el('div', { class: 'm-sub', text: `${plural(p.total_calls || 0, 'call')} · ${fmtBytes(p.total_bytes)}` }));
}
function renderAnalytics(d) {
  $('anStatus').textContent = d.logging_enabled ? 'History is being recorded (today, 7 and 30 days).' : 'Showing this session only — history is not being recorded.';
  $('anStatus').title = d.log_dir || '';
  $('anHistoryNote').hidden = !!d.logging_enabled;
  anPerTool = d.per_tool || [];
  histAnalytics = {
    today: (d.today && d.today.latency_buckets) ? bucketsToArray(d.today.latency_buckets) : null,
    week: (d.last_7_days && d.last_7_days.latency_buckets) ? bucketsToArray(d.last_7_days.latency_buckets) : null,
  };
  if (currentTab === 'overview') renderHistogram();
  setKids($('anPeriods'), [periodCard('This session', d.session), periodCard('Today', d.today), periodCard('Last 7 days', d.last_7_days), periodCard('Last 30 days', d.last_30_days)]);
  const pres = d.presentation || { calls: 0, total_bytes: 0, estimated_tokens: 0 };
  const sess = d.session || { total_calls: 0, total_bytes: 0, estimated_tokens: 0 };
  const per = (t, c) => c > 0 ? Math.round(t / c) : 0;
  setKids($('anSplit'), [
    el('div', { class: 'split-item' },
      el('div', { class: 's-title', text: 'Tool list' }),
      el('div', { class: 's-desc', text: 'The tool descriptions sent when an app asks what it can do' }),
      el('div', { class: 's-num', text: '~' + fmtNum(pres.estimated_tokens) + ' tokens' }),
      el('div', { class: 'm-sub', text: `${plural(pres.calls || 0, 'request')} · ${fmtBytes(pres.total_bytes)} · ~${fmtNum(per(pres.estimated_tokens, pres.calls))} per request` })),
    el('div', { class: 'split-item' },
      el('div', { class: 's-title', text: 'Tool results' }),
      el('div', { class: 's-desc', text: 'What the tools sent back to apps' }),
      el('div', { class: 's-num', text: '~' + fmtNum(sess.estimated_tokens) + ' tokens' }),
      el('div', { class: 'm-sub', text: `${plural(sess.total_calls || 0, 'call')} · ${fmtBytes(sess.total_bytes)} · ~${fmtNum(per(sess.estimated_tokens, sess.total_calls))} per call` })),
  ]);
  renderToolTable();
  renderRepoTable(d.per_repo || []);
}
function renderToolTable() {
  if (!anPerTool.length) { setKids($('anToolTable'), [el('p', { class: 'empty', text: 'No tool calls yet this session.' })]); return; }
  const rows = [...anPerTool].sort((a, b) => {
    const k = anSort.key, av = a[k], bv = b[k];
    if (k === 'tool' || k === 'last_called') return anSort.dir * String(av || '').localeCompare(String(bv || ''));
    return anSort.dir * ((av || 0) - (bv || 0));
  });
  const cols = [['tool', 'Tool', false], ['calls', 'Calls', true], ['estimated_tokens', 'Tokens', true], ['total_bytes', 'Size', true],
    ['avg_duration_ms', 'Avg time', true], ['errors', 'Errors', true], ['last_called', 'Last call', false]];
  const head = el('tr', null, cols.map(([k, label, num]) => {
    const active = anSort.key === k;
    return el('th', { class: num ? 'num' : null, scope: 'col', 'aria-sort': active ? (anSort.dir < 0 ? 'descending' : 'ascending') : null },
      el('button', { type: 'button', class: 'sort-btn', 'aria-pressed': active ? 'true' : 'false', text: label + (active ? (anSort.dir < 0 ? ' ▾' : ' ▴') : ''), onclick: () => sortTools(k) }));
  }));
  const body = rows.map(t => el('tr', null,
    el('td', { class: 'name', text: t.tool }),
    el('td', { class: 'num', text: fmtNum(t.calls) }),
    el('td', { class: 'num', text: fmtNum(t.estimated_tokens) }),
    el('td', { class: 'num', text: fmtBytes(t.total_bytes) }),
    el('td', { class: 'num', text: (t.avg_duration_ms || 0).toFixed(1) + ' ms' }),
    el('td', { class: 'num', text: String(t.errors || 0) }),
    el('td', { text: t.last_called ? fmtClock(t.last_called) : '—' })));
  setKids($('anToolTable'), [el('table', { class: 'data' }, el('thead', null, head), el('tbody', null, body))]);
}
function sortTools(key) {
  if (anSort.key === key) anSort.dir = -anSort.dir;
  else { anSort.key = key; anSort.dir = (key === 'tool' || key === 'last_called') ? 1 : -1; }
  renderToolTable();
}
function renderRepoTable(repos) {
  if (!repos.length) { setKids($('anRepoTable'), [el('p', { class: 'empty', text: 'No folder activity yet this session.' })]); return; }
  const head = el('tr', null, ['Folder', 'Calls', 'Tokens', 'Size', 'Tools used'].map((h, i) => el('th', { class: i ? 'num' : null, scope: 'col', text: h })));
  const body = repos.map(r => el('tr', null,
    el('td', { class: 'name', text: r.repo }),
    el('td', { class: 'num', text: fmtNum(r.calls) }),
    el('td', { class: 'num', text: fmtNum(r.estimated_tokens) }),
    el('td', { class: 'num', text: fmtBytes(r.total_bytes) }),
    el('td', { class: 'num', text: String(r.tools_used) })));
  setKids($('anRepoTable'), [el('table', { class: 'data' }, el('thead', null, head), el('tbody', null, body))]);
}
async function exportAnalytics(range) {
  if (!range) return;
  try {
    const r = await fetchAuthed('/analytics/export?range=' + encodeURIComponent(range));
    if (!r) return;
    if (!r.ok) throw new Error('The server answered ' + r.status + '.');
    const text = await r.text();
    if (!text) { $('anStatus').textContent = 'Nothing to download for that range (is file logging on?).'; return; }
    downloadBlob(text, 'application/x-ndjson', 'surgicalfs-analytics-' + range + '.jsonl');
  } catch (e) { $('anStatus').textContent = 'Download failed: ' + errText(e); }
  finally { $('anExport').value = ''; }
}
function downloadBlob(text, type, name) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el('a', { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  URL.revokeObjectURL(url);
}
$('anRefresh').addEventListener('click', loadAnalytics);
$('anExport').addEventListener('change', () => exportAnalytics($('anExport').value));

// ══════════════ Logs ══════════════
let logFiles = [];
async function loadLogging() {
  try { LOGGING = await api('/admin/logging'); renderRestartBar(); } catch (_) { /* keep */ }
}
async function loadLogs() {
  const n = $('logLines').value;
  try {
    const [d] = await Promise.all([api('/logs?lines=' + encodeURIComponent(n)), loadLogging()]);
    renderLogs(d);
  } catch (e) { $('logState').textContent = 'Could not load logs: ' + errText(e); }
}
function renderLogs(d) {
  const st = LOGGING;
  // The button offers the opposite of what the NEXT start will do, so on/off can
  // be flipped freely and applied with one restart.
  const nextOn = (st && st.pending) ? st.pending.enabled : d.enabled;
  const pendingDiff = !!(st && st.restart_required && st.pending);
  let text;
  if (d.enabled) text = 'On — writing to ' + (d.log_dir || 'the log folder') + (READY && READY.retention_days ? `, kept for ${READY.retention_days} days` : '') + '.';
  else text = 'Off — no log files are written, and usage history is not recorded.';
  if (pendingDiff) text += ` After a restart: ${st.pending.enabled ? 'on' + (st.pending.log_dir ? ' (' + st.pending.log_dir + ')' : '') : 'off'}.`;
  $('logState').textContent = text;
  const btn = $('logToggle');
  btn.hidden = false;
  btn.textContent = nextOn ? 'Turn off' : 'Turn on';
  btn.className = 'btn' + (nextOn ? ' danger' : ' primary');
  $('logHelp').textContent = nextOn
    ? 'Server logs and usage history are written to files. Turning this off applies after a restart; existing files are kept.'
    : 'Turn on to keep server logs and usage history (today, 7 and 30 days, comparisons, downloads). Files go next to the config file in a “logs” folder and are kept for 30 days. Applies after a restart.';
  $('logFilesCard').hidden = !d.enabled;
  $('logTailCard').hidden = !d.enabled;
  if (!d.enabled) return;
  logFiles = d.files || [];
  setKids($('logFiles'), logFiles.length ? logFiles.map(f => el('li', { class: 'row' },
    el('div', { class: 'row-main' }, el('div', { class: 'row-title', text: f.date || f.name }), el('div', { class: 'row-meta' }, el('span', { class: 'mono', text: f.name }), el('span', { text: fmtBytes(f.size_bytes) }))),
    el('div', { class: 'row-actions' }, el('button', { type: 'button', class: 'btn sm', text: 'Download', onclick: () => downloadLog(f) }))))
    : [el('li', { class: 'row' }, el('p', { class: 'empty', text: 'No log files yet.' }))]);
  $('logTailSub').textContent = logFiles.length ? 'From ' + logFiles[0].name : 'No file yet';
  const lines = (d.tail || []).map(renderLogLine);
  setKids($('logTail'), lines.length ? lines : [el('span', { class: 'help', text: 'Empty.' })]);
  $('logTail').scrollTop = $('logTail').scrollHeight;
}
function renderLogLine(line) {
  try {
    const j = JSON.parse(line);
    const lvl = String(j.level || '').toUpperCase();
    let msg = (j.fields && j.fields.message != null) ? j.fields.message : (j.message != null ? j.message : line);
    if (typeof msg !== 'string') msg = JSON.stringify(msg);
    return el('div', { class: 'log-line' },
      el('span', { class: 'lts', text: j.timestamp ? fmtClock(j.timestamp) : '' }),
      el('span', { class: 'llv ' + (/^[A-Z]+$/.test(lvl) ? lvl : ''), text: lvl }),
      el('span', { class: 'lmsg', text: msg }));
  } catch (_) {
    return el('div', { class: 'log-line raw' }, el('span', { class: 'lmsg', text: line }));
  }
}
async function downloadLog(f) {
  try {
    const r = await fetchAuthed('/logs/download?file=' + encodeURIComponent(f.name));
    if (!r) return;
    if (!r.ok) throw new Error('The server answered ' + r.status + '.');
    downloadBlob(await r.text(), 'text/plain', f.name);
  } catch (e) { say('logResult', 'err', 'Download failed: ' + errText(e)); }
}
$('logToggle').addEventListener('click', async () => {
  const turnOff = $('logToggle').textContent === 'Turn off';
  if (turnOff) {
    const ok = await confirmDialog({ title: 'Turn off file logging?', body: 'Existing log files are kept. New entries stop after the next restart, and usage history stops being recorded.', confirm: 'Turn off', danger: true });
    if (!ok) return;
  }
  try {
    const r = await api('/admin/logging', { action: turnOff ? 'disable' : 'enable' });
    await loadLogs();
    const st = LOGGING;
    if (st && !st.restart_required) say('logResult', 'ok', 'Saved — this matches what is running now.');
    else say('logResult', 'staged', turnOff ? 'Logging will be turned off — restart to apply.' : 'Logging will write to ' + (r.log_dir || 'the log folder') + ' — restart to apply.');
  } catch (e) { say('logResult', 'err', errText(e)); }
});
$('logLines').addEventListener('change', loadLogs);
$('logRefresh').addEventListener('click', loadLogs);

// ══════════════ Settings ══════════════
let LIMITS = null;
const LIMIT_ROWS = [ // [input, "same" checkbox, override key, effective key]
  ['limPdf', 'limPdfSame', 'max_pdf_file_size', 'effective_pdf_file_size'],
  ['limImage', 'limImageSame', 'max_image_file_size', 'effective_image_file_size'],
  ['limPptx', 'limPptxSame', 'max_pptx_file_size', 'effective_pptx_file_size'],
];
async function loadLimits() {
  try { renderLimits(await api('/admin/limits')); } catch (e) { $('limSource').textContent = 'Could not load the limits: ' + errText(e); }
}
function renderLimits(d) {
  LIMITS = d;
  $('limMax').value = fmtMiB(d.max_file_size);
  for (const [inp, same, key, eff] of LIMIT_ROWS) {
    const follow = d[key] == null;
    $(same).checked = follow;
    $(inp).disabled = follow;
    $(inp).value = fmtMiB(follow ? d.max_file_size : (d[eff] != null ? d[eff] : d[key]));
  }
  const bounds = `${fmtMiB(d.min)}–${fmtMiB(d.max)} MB`;
  for (const id of ['limMax', ...LIMIT_ROWS.map(r => r[0])]) { $(id).min = d.min / MiB; $(id).max = d.max / MiB; }
  $('limSource').textContent = (d.source === 'sidecar' ? 'Using values saved from this page.' : 'Using the config file values.')
    + ` Allowed range: ${bounds}.` + (d.persisted ? '' : ' Changes here are not saved and reset on restart.');
  const c = d.config || {};
  const cv = k => c[k] == null ? 'same as all files' : fmtMiB(c[k]) + ' MB';
  $('limDefaults').textContent = `Config file: all files ${fmtMiB(c.max_file_size)} MB · PDF ${cv('max_pdf_file_size')} · images ${cv('max_image_file_size')} · PowerPoint ${cv('max_pptx_file_size')}.`;
}
function syncSame() {
  for (const [inp, same] of LIMIT_ROWS) {
    $(inp).disabled = $(same).checked;
    if ($(same).checked) $(inp).value = $('limMax').value;
  }
}
$('limMax').addEventListener('input', syncSame);
for (const [, same] of LIMIT_ROWS) $(same).addEventListener('change', syncSame);
$('limitsForm').addEventListener('submit', async e => {
  e.preventDefault();
  const lo = LIMITS ? LIMITS.min : MiB, hi = LIMITS ? LIMITS.max : 1024 * MiB;
  const toBytes = id => Math.round(parseFloat($(id).value) * MiB);
  const bad = v => !Number.isFinite(v) || v < lo || v > hi;
  const body = { action: 'set', max_file_size: toBytes('limMax') };
  if (bad(body.max_file_size)) { say('limResult', 'err', `Each limit must be between ${fmtMiB(lo)} and ${fmtMiB(hi)} MB.`); $('limMax').focus(); return; }
  for (const [inp, same, key] of LIMIT_ROWS) {
    // null = follow the general limit; a number = its own limit.
    body[key] = $(same).checked ? null : toBytes(inp);
    if (body[key] !== null && bad(body[key])) { say('limResult', 'err', `Each limit must be between ${fmtMiB(lo)} and ${fmtMiB(hi)} MB.`); $(inp).focus(); return; }
  }
  try { renderLimits(await api('/admin/limits', body)); say('limResult', 'ok', 'Applied — in effect from the next tool call.'); }
  catch (err) { say('limResult', 'err', errText(err)); }
});
$('limReset').addEventListener('click', async () => {
  const ok = await confirmDialog({ title: 'Reset the file size limits?', body: 'The limits go back to the values in the config file, starting with the next tool call.', confirm: 'Reset' });
  if (!ok) return;
  try { renderLimits(await api('/admin/limits', { action: 'reset' })); say('limResult', 'ok', 'Reset to the config file values — applied.'); }
  catch (e) { say('limResult', 'err', errText(e)); }
});

$('refreshSelect').value = String(POLL_MS);
$('refreshSelect').addEventListener('change', () => { setPollInterval($('refreshSelect').value); store('poll', String(POLL_MS)); });
$('feedLimit').value = String(MAX_FEED);
$('feedLimitLabel').textContent = MAX_FEED;
$('feedLimit').addEventListener('change', () => {
  MAX_FEED = parseInt($('feedLimit').value, 10) || 100;
  store('feed', String(MAX_FEED));
  $('feedLimitLabel').textContent = MAX_FEED;
  const feed = $('feed');
  while (feed.children.length > MAX_FEED) feed.lastChild.remove();
});

function renderServerFacts() {
  const r = READY || {}, h = lastHealth || {};
  const facts = [
    ['Version', h.version ? 'v' + h.version : '—'],
    ['Address for AI apps', r.mcp_bind ? el('span', { class: 'mono', text: r.mcp_bind + '/mcp' }) : '—'],
    ['Address of this page', r.control_bind ? el('span', { class: 'mono', text: r.control_bind }) : '—'],
    ['Tunnel address', r.tunnel_url ? el('span', { class: 'mono', text: r.tunnel_url }) : 'Not set'],
    ['Config file', r.config_source ? el('span', { class: 'mono', text: r.config_source }) : 'None (folders given on the command line)'],
    ['Log folder', r.log_dir ? el('span', { class: 'mono', text: r.log_dir }) : 'File logging is off'],
    ['Read-only', r.read_only ? 'Yes — tools that change files are off' : 'No'],
    ['Access token', r.auth_enabled ? 'Set' : 'Not set'],
  ];
  setKids($('serverFacts'), facts.flatMap(([k, v]) => [el('dt', { text: k }), el('dd', null, v)]));
}

// ══════════════ Folders the tools can reach ══════════════
// The card in Settings (0.7.3). The server keeps and judges the list (/admin/folders);
// this page only shows it, lets the operator edit a copy, and asks the server to check
// and save it. A change applies at the next restart. Every name and path from the server
// reaches the page through textContent. A path is shown through showPath (below); the
// path that is SENT is always the real one.
//
// The rules of the view are plain functions between the two marker lines below. They
// touch no page, no network and no storage, and scripts/e2e/dashboard-sim/folders-rules.js
// cuts them out of this file and runs them on their own.
// <folders-rules>
// Format characters (Unicode category Cf: direction overrides and marks, zero-width
// characters, the byte order mark, tag characters) are taken out of a path before it
// is shown, and control characters (and the line and paragraph separators) are shown as
// "?": the two rules the server applies to a name it shows (`sanitize`).
const FORMAT_CHARS = /[\u00AD\u0600-\u0605\u061C\u06DD\u070F\u0890\u0891\u08E2\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF\uFFF9-\uFFFB\u{110BD}\u{110CD}\u{13430}-\u{1343F}\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0001}\u{E0020}-\u{E007F}]/gu;
const CONTROL_CHARS = /[\u0000-\u001F\u007F-\u009F\u2028\u2029]/gu;
function showPath(s) {
  const was = String(s);
  const text = was.replace(FORMAT_CHARS, '').replace(CONTROL_CHARS, '?');
  return { text, changed: text !== was };
}
// A path as its parts, compared one by one (never by a bare prefix: `C:\ab` is not
// inside `C:\a`). `rules` comes from the server: its separator (on Windows both `\`
// and `/` separate, and a path may end with one) and whether case is ignored.
function pathParts(p, rules) {
  const text = String(p);
  const windows = rules.separator === '\\';
  const parts = text.split(windows ? /[\\/]+/ : /\/+/).filter(x => x !== '');
  if (windows && /^[\\/]{2}/.test(text)) parts.unshift('\\\\'); // a folder on another computer
  return rules.ignoreCase ? parts.map(x => x.toLowerCase()) : parts;
}
// Is `a` the folder `b`, or inside it?
function isInside(a, b, rules) {
  const x = pathParts(a, rules), y = pathParts(b, rules);
  return y.length <= x.length && y.every((part, i) => part === x[i]);
}
function sameFolder(a, b, rules) {
  const x = pathParts(a, rules), y = pathParts(b, rules);
  return x.length === y.length && x.every((part, i) => part === y[i]);
}
// Is `a` inside `b` and not `b` itself?
function isBelow(a, b, rules) { return isInside(a, b, rules) && !sameFolder(a, b, rules); }
// How a folder of the tree stands to the list being edited and to the places that
// cannot be allowed (`protectedPlaces`: the server's program, config file and settings
// folder, in that order). `listed`: it is in the list. `heldBy`: it lies inside a folder
// of the list. `below`: the folders of the list that lie inside it. `blocked`: the first
// protected place that it is or holds, so it cannot be allowed.
function folderState(path, edit, protectedPlaces, rules) {
  const heldBy = edit.find(e => isBelow(path, e, rules));
  const blocked = (protectedPlaces || []).find(x => isInside(x.path, path, rules));
  return {
    listed: edit.some(e => sameFolder(e, path, rules)),
    heldBy: heldBy === undefined ? null : heldBy,
    below: edit.filter(e => isBelow(e, path, rules)),
    blocked: blocked === undefined ? null : blocked,
  };
}
// What a list adds to, and takes away from, the folders running now.
function folderDiff(running, list, rules) {
  return {
    added: list.filter(e => !running.some(r => sameFolder(r, e, rules))),
    removed: running.filter(r => !list.some(e => sameFolder(r, e, rules))),
  };
}
// The last part of a path, as the server names a folder in a listing. A drive or `/` has no
// last part: it is its own name.
function lastPart(path, rules) {
  const text = String(path);
  const parts = text.split(rules.separator === '\\' ? /[\\/]+/ : /\/+/).filter(x => x !== '');
  return parts.length ? parts[parts.length - 1] : text;
}
// The server cleans a name before it shows it (format characters out, control characters as "?"), while
// the path it sends back stays as it is. A name that is not the last part of its path was cleaned.
function nameWasCleaned(name, path, rules) {
  const text = String(path), shown = String(name);
  return shown !== text && shown !== lastPart(text, rules);
}
// A link in the tree, in words: where it leads (the server read it, never opened it), and whether the
// folder it leads to can be added from here. "Add the folder this leads to" is offered only for a link the
// server follows on this computer (`can_add`). A link that leads to another computer is added by its path,
// as a typed path is; a link the server does not follow (written in a form it does not read, or one that
// cannot be read) is not followed, and the folder is added by its own path.
function linkRow(f) {
  const target = f.target === null || f.target === undefined ? null : showPath(f.target).text;
  const where = target === null ? 'link' : 'link to ' + target;
  if (f.can_add === true) return { text: where, canAdd: true };
  if (f.leaves) return { text: where + ': that folder is on another computer; add it by its path', canAdd: false };
  return { text: where + ': the server does not follow this link; add the folder it leads to by its own path', canAdd: false };
}
// Why "Back to the config file" is refused now, in words, or null when the way back is open.
// `configNow` is the server's look at the config file as a restart would read it.
function configWayBack(configNow) {
  if (!configNow || typeof configNow !== 'object') return null;
  const todo = ' A server started from the config file would not start. Correct the config file, or keep the dashboard’s list.';
  if (!configNow.readable) return 'The config file cannot be read now (' + (configNow.problem || 'it cannot be used') + ').' + todo;
  const list = Array.isArray(configNow.folders) ? configNow.folders : [];
  if (!list.length) return 'The config file lists no folder.' + todo;
  const gone = list.find(f => !f.found);
  if (gone) return 'The config file’s folder ' + showPath(gone.path).text + ' cannot be found now.' + todo;
  return null;
}
// What the "Now" list says of a running folder that is, or holds, one of the server's own places
// (`holds` of GET /admin/folders: program, config or settings): a tool could then reach it.
function holdsWords(holds) {
  const what = { program: 'the server’s own program', config: 'the server’s config file', settings: 'the server’s settings files' }[holds] || 'one of the server’s own places';
  return 'this folder holds ' + what + ': take it out of the list';
}
// A warning of the server's check, in plain words. `shown` turns a path into the text to show.
function warningText(w, shown) {
  const at = shown(w.path);
  switch (w.kind) {
    case 'drive': return at + ' is the top of a drive: the tools will reach the whole drive.';
    case 'share': return at + ' is a folder on another computer. The server connected there as its own account to look at it, and the tools will connect there whenever they use it.';
    case 'link': return shown(w.from === undefined || w.from === null ? '' : w.from) + ' leads to ' + at + '. That is the folder that is allowed.';
    case 'system': return at + ': programs of this computer are kept here; a tool that can write here can change what the computer runs.';
    case 'profile': return at + ': this is, or holds, a person’s whole profile folder: programs’ settings, saved sign-ins and keys are kept there.';
    default: return at + ': ' + w.kind + '.';
  }
}
// </folders-rules>

let FOLDERS = null;         // the last answer of GET /admin/folders
let FOLDERS_ERR = '';       // why there is none
let F_EDIT = null;          // the list being edited (real paths); null while it follows the server
const F_LISTS = new Map();  // a folder's path ('' for the drives) -> { loading } | { error } | { listing }
const F_OPEN = new Set();   // the paths of the folders opened in the tree
let F_GEN = 0;              // raised by "Refresh the tree": answers that were asked for before it are dropped
let F_BUSY = false;         // a check, a save or a change back is under way
const HIDDEN_NOTE = ' (holds characters that are not shown)';
const BLOCK_WORDS = {
  program: 'it holds the server’s own program',
  config: 'it holds the server’s config file',
  settings: 'it holds the server’s settings files',
};
const LEFT_OUT_WORDS = {
  'not found': 'not found',
  'not a folder': 'it is not a folder',
  'not a full path': 'it is not a full path',
  'leads somewhere else now': 'it leads somewhere else now (a link was put in its place)',
  'cannot be looked at': 'a part of its path cannot be looked at by the server',
};
function folderRules() { return { separator: (FOLDERS && FOLDERS.separator) || '\\', ignoreCase: !!(FOLDERS && FOLDERS.ignore_case) }; }
// A path as text for a sentence, and as a node for a list.
function pathText(p) { const s = showPath(p); return s.text + (s.changed ? HIDDEN_NOTE : ''); }
function pathsText(list) { return list.map(pathText).join('; '); }
function pathNode(p, extra) {
  const s = showPath(p);
  return el('span', { class: 'path-text' }, el('span', { class: 'mono', text: s.text }), s.changed ? el('span', { class: 'muted', text: HIDDEN_NOTE }) : null, extra);
}
// What a restart would run: the dashboard's list when there is one (none when it cannot
// be read), else the config file's.
function folderBase() {
  const d = FOLDERS;
  if (!d) return [];
  if (!d.can_change) return d.running.map(r => r.path);
  if (d.saved_unreadable) return [];
  return (d.saved != null ? d.saved : d.config).slice();
}
function folderList() { return F_EDIT || folderBase(); }
function folderDirty() {
  if (!F_EDIT || !FOLDERS) return false;
  const base = folderBase(), rules = folderRules();
  return F_EDIT.length !== base.length || F_EDIT.some(e => !base.some(b => sameFolder(b, e, rules)));
}

async function loadFolders() {
  try { applyFolders(await api('/admin/folders'), false); }
  catch (e) {
    FOLDERS_ERR = 'The folders could not be loaded: ' + errText(e);
    renderFolders();
  }
}
function applyFolders(d, resetEdit) {
  if (!d || typeof d !== 'object' || !Array.isArray(d.running) || !Array.isArray(d.config) || !Array.isArray(d.left_out) || !Array.isArray(d.protected)) {
    throw new Error('The server did not answer as expected.');
  }
  FOLDERS = d;
  FOLDERS_ERR = '';
  if (resetEdit || !folderDirty()) F_EDIT = null;
  // "Saved. The new list applies when the server restarts." is no longer true once it has restarted.
  if (!d.restart_required && /\bstaged\b/.test($('foldersResult').className)) clearSay('foldersResult');
  renderRestartBar();
  renderFolders();
  if (currentTab === 'settings') ensureDrives();
}
function ensureDrives() {
  if (FOLDERS && FOLDERS.can_change && !F_LISTS.has('')) loadLevel(null);
}
// The folders directly inside a folder (the drives for null), asked for when it is opened.
async function loadLevel(path) {
  const key = path === null ? '' : path;
  const gen = F_GEN;
  F_LISTS.set(key, { loading: true });
  renderFolderTree();
  let entry;
  try {
    const listing = await api('/admin/folders/list' + (path === null ? '' : '?path=' + encodeURIComponent(path)));
    if (!listing || !Array.isArray(listing.folders)) throw new Error('The server did not answer as expected.');
    entry = { listing };
  } catch (e) { entry = { error: errText(e) }; }
  if (gen !== F_GEN) return;
  F_LISTS.set(key, entry);
  renderFolderTree();
}

// Rendering ------------------------------------------------------------------------
function renderFolders() {
  const d = FOLDERS;
  $('foldersBody').hidden = !d;
  if (!d) {
    setKids($('foldersBanners'), [FOLDERS_ERR ? el('div', { class: 'notice notice-bad', text: FOLDERS_ERR }) : el('p', { class: 'help', text: 'Loading…' })]);
    return;
  }
  const editable = d.can_change;
  const banners = [];
  if (d.started_unreadable) banners.push(el('div', { class: 'notice notice-bad', text: 'The saved list of folders could not be read when the server started, so no folder is allowed. The tools refuse every path until you save the list again or go back to the config file, and restart.' }));
  else if (d.running.length === 0) banners.push(el('div', { class: 'notice notice-warn', text: 'No folder is allowed now, so the tools refuse every path.' }));
  if (d.saved_unreadable) banners.push(el('div', { class: 'notice notice-warn', text: 'The saved list of folders cannot be read now. If the server restarts before it is saved again, no folder is allowed. Save the list again or go back to the config file.' }));
  if (!editable) banners.push(el('div', { class: 'notice notice-warn', text: d.why_not || 'The folders cannot be changed here.' }));
  setKids($('foldersBanners'), banners);

  const source = {
    config: 'These come from the config file.',
    dashboard: 'These come from the list saved in this dashboard, which takes the place of the config file’s list.',
    'command line': 'These were given on the command line.',
  }[d.source] || '';
  $('foldersNowSource').textContent = source;
  const now = d.running.map(r => el('li', null, pathNode(r.path), r.found ? null : el('span', { class: 'tag bad', text: 'not found' }),
    r.holds ? el('span', { class: 'tag bad', text: holdsWords(r.holds) }) : null));
  for (const l of d.left_out) now.push(el('li', null, pathNode(l.path), el('span', { class: 'tag warn', text: 'left out at the start: ' + (LEFT_OUT_WORDS[l.reason] || l.reason) })));
  setKids($('foldersNow'), now.length ? now : [el('li', { class: 'muted', text: 'None. The tools refuse every path.' })]);

  $('foldersAfterBox').hidden = !editable;
  $('foldersEditor').hidden = !editable;
  if (!editable) return;
  renderFolderAfter();
  renderFolderTree();
  const dirty = folderDirty();
  $('foldersSave').disabled = F_BUSY || !(dirty || d.saved_unreadable);
  $('foldersDiscard').disabled = F_BUSY || !dirty;
  // The way back is open only while the server would start from the config file as it is now.
  const offered = d.saved != null || d.saved_unreadable;
  const why = configWayBack(d.config_now);
  $('foldersConfig').hidden = !offered;
  $('foldersConfig').disabled = F_BUSY || why !== null;
  $('foldersConfigWhy').textContent = offered && why !== null ? why : '';
  $('foldersConfigWhy').hidden = !(offered && why !== null);
  $('foldersAdd').disabled = F_BUSY;
}
// "After the restart": the list being edited, what it adds and what it takes away.
function renderFolderAfter() {
  const d = FOLDERS, rules = folderRules();
  const list = folderList();
  const diff = folderDiff(d.running.map(r => r.path), list, rules);
  const dirty = folderDirty();
  $('foldersAfterNote').textContent = dirty ? 'You have changes that are not saved yet.'
    : d.restart_required ? 'Saved. This applies when the server restarts.'
      : 'The same as now.';
  const rows = list.map(e => {
    const holder = list.find(o => isBelow(e, o, rules));
    const place = (d.protected || []).find(x => isInside(x.path, e, rules));
    return el('li', null,
      pathNode(e),
      diff.added.includes(e) ? el('span', { class: 'tag new', text: 'added' }) : null,
      holder !== undefined ? el('span', { class: 'tag warn', text: 'inside ' + pathText(holder) + ': left out when saved' }) : null,
      place ? el('span', { class: 'tag bad', text: 'cannot be saved: ' + BLOCK_WORDS[place.what] }) : null,
      el('button', { type: 'button', class: 'link-btn', text: 'Remove', 'aria-label': 'Remove ' + pathText(e) + ' from the list', disabled: F_BUSY, onclick: () => untickFolder(e) }));
  });
  for (const r of diff.removed) rows.push(el('li', null, el('span', { class: 'struck' }, pathNode(r)), el('span', { class: 'tag warn', text: 'removed' })));
  if (!list.length) rows.unshift(el('li', { class: 'muted', text: 'None. The tools will refuse every path.' }));
  setKids($('foldersAfter'), rows);
}
function renderFolderTree() {
  if (!FOLDERS || !FOLDERS.can_change) return;
  keepFolderFocus(() => setKids($('foldersTree'), levelRows(null)));
}
// Redrawing builds the rows again; the control that had the focus gets it back.
function keepFolderFocus(draw) {
  const a = document.activeElement;
  const want = a && a.dataset && a.dataset.role ? [a.dataset.role, a.dataset.path] : null;
  draw();
  if (!want) return;
  for (const n of document.querySelectorAll('#foldersTree [data-role]')) {
    if (n.dataset.role === want[0] && n.dataset.path === want[1]) { n.focus(); break; }
  }
}
function treeNote(text, bad) { return el('li', { class: 'tree-note' + (bad ? ' bad' : ''), text }); }
// The rows inside one folder (the drives for null).
function levelRows(path) {
  const entry = F_LISTS.get(path === null ? '' : path);
  if (!entry) return [];
  if (entry.loading) return [treeNote('Loading…')];
  if (entry.error) return [treeNote(entry.error, true)];
  const l = entry.listing, rows = [];
  if (l.unreadable) rows.push(treeNote(l.unreadable, true));
  for (const f of l.folders) rows.push(folderRow(f));
  if (!l.folders.length && !l.unreadable) rows.push(treeNote(path === null ? 'No drives were found. Add a folder by its path.' : 'No folders inside.'));
  if (l.truncated) rows.push(treeNote(`Only the first ${l.folders.length.toLocaleString('en-US')} folders are shown. A folder that is not shown can be added by its path.`));
  if (l.skipped) rows.push(treeNote(`${plural(l.skipped, 'name')} could not be shown.`));
  return rows;
}
function folderRow(f) {
  const rules = folderRules(), edit = folderList();
  const st = folderState(f.path, edit, FOLDERS.protected, rules);
  const shown = showPath(f.path);
  const cleaned = nameWasCleaned(f.name, f.path, rules) ? el('span', { class: 'muted', text: HIDDEN_NOTE }) : null;
  if (f.link) {
    const words = linkRow(f);
    return el('li', { class: 'tree-item', 'data-path': f.path },
      el('div', { class: 'tree-row' },
        el('span', { class: 'tree-spacer' }),
        el('span', { class: 'tree-spacer box' }),
        el('span', { class: 'tree-name', text: f.name }), cleaned,
        el('span', { class: 'tag' + (words.canAdd ? '' : ' warn'), text: words.text }),
        words.canAdd ? el('button', { type: 'button', class: 'link-btn', text: 'Add the folder this leads to', 'data-role': 'link', 'data-path': f.path, 'aria-label': 'Add the folder that the link ' + shown.text + ' leads to', disabled: F_BUSY, onclick: () => addFolder(f.path) }) : null));
  }
  const open = F_OPEN.has(f.path);
  const held = st.heldBy !== null;
  const checked = held || st.listed;
  const off = F_BUSY || held || (!st.listed && st.blocked !== null);
  const notes = [];
  if (held) notes.push(el('span', { class: 'tree-note', text: 'allowed through ' + pathText(st.heldBy) + '; untick that folder to change this' }));
  else if (st.listed && st.blocked) notes.push(el('span', { class: 'tree-note bad', text: 'cannot be saved: ' + BLOCK_WORDS[st.blocked.what] }));
  else if (st.blocked) notes.push(el('span', { class: 'tree-note bad', text: 'cannot be allowed: ' + BLOCK_WORDS[st.blocked.what] }));
  if (st.below.length) notes.push(el('span', { class: 'tag new', text: st.below.length === 1 ? '1 allowed folder inside' : st.below.length + ' allowed folders inside' }));
  const opener = el('button', { type: 'button', class: 'tree-opener', 'aria-expanded': open ? 'true' : 'false', 'aria-label': 'Folders inside ' + f.name, 'data-role': 'opener', 'data-path': f.path, onclick: () => toggleOpenFolder(f) },
    el('span', { class: 'chev', 'aria-hidden': 'true', text: '▶' }));
  const box = el('input', { type: 'checkbox', checked, disabled: off, 'aria-label': 'Allow ' + shown.text + (shown.changed ? HIDDEN_NOTE : ''), 'data-role': 'check', 'data-path': f.path });
  box.addEventListener('change', () => { if (box.checked) tickFolder(f.path); else untickFolder(f.path); });
  return el('li', { class: 'tree-item', 'data-path': f.path },
    el('div', { class: 'tree-row' }, opener, el('label', { class: 'tree-check' }, box, el('span', { class: 'tree-name', text: f.name })), cleaned, notes),
    open ? el('ul', { class: 'tree-children' }, levelRows(f.path)) : null);
}

// Actions --------------------------------------------------------------------------
function toggleOpenFolder(f) {
  if (F_OPEN.has(f.path)) F_OPEN.delete(f.path);
  else {
    F_OPEN.add(f.path);
    if (!F_LISTS.has(f.path)) loadLevel(f.path);
  }
  renderFolderTree();
}
function tickFolder(path) {
  const rules = folderRules(), list = folderList();
  F_EDIT = list.some(e => sameFolder(e, path, rules)) ? list.slice() : [...list, path];
  afterFolderEdit();
}
function untickFolder(path) {
  const rules = folderRules();
  F_EDIT = folderList().filter(e => !sameFolder(e, path, rules));
  afterFolderEdit();
}
function afterFolderEdit() {
  clearSay('foldersResult');
  clearSay('foldersAddResult');
  renderFolders();
}
// "Refresh the tree": the drives and every folder that is open are asked for again.
$('foldersRefresh').addEventListener('click', () => {
  F_GEN++;
  const open = [...F_OPEN];
  F_LISTS.clear();
  loadLevel(null);
  for (const p of open) loadLevel(p);
});
// "Add a folder by its path" (and "Add the folder this leads to" of a link): the path and
// the edited list are checked by the server, and the list BECOMES what it answers, so
// that the real path is what is kept.
async function addFolder(path) {
  const typed = path.trim().replace(/^"(.*)"$/, '$1').trim(); // "Copy as path" puts the path in quotes
  if (!typed) { say('foldersAddResult', 'err', 'Type the full path of a folder.'); return; }
  const before = folderList();
  F_BUSY = true;
  renderFolders();
  let c;
  try { c = await api('/admin/folders', { action: 'check', folders: [...before, typed] }); }
  catch (e) { say('foldersAddResult', 'err', errText(e)); return; }
  finally { F_BUSY = false; renderFolders(); }
  if (!c || !Array.isArray(c.folders)) { say('foldersAddResult', 'err', 'The server did not answer as expected.'); return; }
  const rules = folderRules();
  const added = c.folders.filter(e => !before.some(b => sameFolder(b, e, rules)));
  F_EDIT = c.folders;
  if (!folderDirty()) F_EDIT = null;
  const said = [];
  if (added.length) said.push(`Added ${pathsText(added)}.`);
  const dropped = Array.isArray(c.dropped) ? c.dropped : [];
  if (!added.length && dropped.length) said.push(`${pathText(dropped[0].path)} is already inside ${pathText(dropped[0].inside)}, which is in the list.`);
  else if (dropped.length) said.push(`Left out, because it lies inside another folder of the list: ${dropped.map(x => pathText(x.path) + ' (inside ' + pathText(x.inside) + ')').join('; ')}.`);
  if (!added.length && !dropped.length) said.push('That folder was already in the list.');
  const warnings = Array.isArray(c.warnings) ? c.warnings : [];
  for (const w of warnings) said.push(folderWarning(w));
  renderFolders();
  say('foldersAddResult', warnings.length ? 'warn' : 'ok', said.join(' '), warnings.length ? 0 : undefined);
  if (typed === $('foldersAddInput').value.trim().replace(/^"(.*)"$/, '$1').trim()) $('foldersAddInput').value = '';
}
// A warning of the server's check, in plain words (the words are in the rules block).
function folderWarning(w) { return warningText(w, pathText); }
function pathItems(paths, tagFor) {
  return el('ul', { class: 'dlg-list' }, paths.map(p => el('li', null, pathNode(p), tagFor && tagFor(p) ? el('span', { class: 'tag new', text: tagFor(p) }) : null)));
}
// The confirm step of "Save": the server's own answer, so what is confirmed is what is written.
function folderConfirmNodes(c, changed) {
  const rules = folderRules();
  const diff = folderDiff(FOLDERS.running.map(r => r.path), c.folders, rules);
  const nodes = [];
  if (changed) nodes.push(el('p', { class: 'warn-text', text: 'A folder changed after you looked at the list (for example, a link was put in its place), so nothing was saved. This is the list as it is now. Look at it again before you save.' }));
  nodes.push(el('p', { text: c.folders.length ? `After the restart the tools can reach ${plural(c.folders.length, 'folder')}, and everything inside them:` : 'After the restart the tools can reach no folder.' }));
  if (c.folders.length) nodes.push(pathItems(c.folders, p => (diff.added.includes(p) ? 'added' : null)));
  if (diff.removed.length) {
    nodes.push(el('p', { text: 'Taken away from what the tools reach now:' }));
    nodes.push(pathItems(diff.removed));
  }
  if (c.dropped.length) {
    nodes.push(el('p', { text: 'Left out, because each lies inside another folder of the list:' }));
    nodes.push(el('ul', { class: 'dlg-list' }, c.dropped.map(x => el('li', null, pathNode(x.path), el('span', { class: 'muted', text: ' inside ' + pathText(x.inside) })))));
  }
  for (const w of c.warnings) nodes.push(el('p', { class: 'warn-text', text: folderWarning(w) }));
  if (c.empty) nodes.push(el('p', { class: 'warn-text', text: 'The list is empty: the tools will reach nothing.' }));
  nodes.push(el('p', { text: 'The list is saved now and applies when the server restarts. The config file is not changed.' }));
  return nodes;
}
async function saveFolders() {
  if (F_BUSY || !FOLDERS) return;
  clearSay('foldersResult');
  F_BUSY = true;
  renderFolders();
  try {
    // The server saves only what its check answered. When a folder changed between the confirm step
    // and the save, it says so (409) and writes nothing: the list is checked again and shown again.
    let changed = false;
    for (let round = 0; round < 3; round++) {
      let c;
      try { c = await api('/admin/folders', { action: 'check', folders: folderList() }); }
      catch (e) { say('foldersResult', 'err', errText(e)); return; }
      if (!c || !Array.isArray(c.folders) || !Array.isArray(c.dropped) || !Array.isArray(c.warnings)) { say('foldersResult', 'err', 'The server did not answer as expected.'); return; }
      const ok = await confirmDialog({ title: 'Save the allowed folders?', confirm: 'Save', nodes: folderConfirmNodes(c, changed) });
      if (!ok) return;
      let d;
      try { d = await api('/admin/folders', { action: 'save', folders: c.folders }); }
      catch (e) {
        if (e && e.status === 409 && /^The folders are not as they were checked/.test(e.message || '')) { changed = true; continue; }
        say('foldersResult', 'err', errText(e));
        return;
      }
      applyFolders(d, true);
      clearSay('foldersAddResult');
      say('foldersResult', d.restart_required ? 'staged' : 'ok', d.restart_required ? 'Saved. The new list applies when the server restarts.' : 'Saved. This is what is running now.', 0);
      return;
    }
    say('foldersResult', 'err', 'The folders keep changing, so nothing was saved. Try again in a moment.');
  } catch (e) {
    say('foldersResult', 'err', errText(e));
  } finally {
    F_BUSY = false;
    renderFolders();
  }
}
$('foldersSave').addEventListener('click', saveFolders);
$('foldersDiscard').addEventListener('click', () => {
  F_EDIT = null;
  clearSay('foldersAddResult');
  say('foldersResult', 'info', 'Your changes were dropped.', 6000);
  renderFolders();
});
$('foldersConfig').addEventListener('click', async () => {
  if (F_BUSY || !FOLDERS) return;
  // The config file as the server reads it now (not as it was read at the start).
  const now = FOLDERS.config_now;
  const cfg = now && Array.isArray(now.folders) ? now.folders : FOLDERS.config.map(path => ({ path, found: true }));
  const ok = await confirmDialog({
    title: 'Go back to the config file?', confirm: 'Go back',
    nodes: [
      el('p', { text: 'The list saved in this dashboard is removed. After the restart the tools reach the folders of the config file:' }),
      cfg.length ? el('ul', { class: 'dlg-list' }, cfg.map(f => el('li', null, pathNode(f.path), f.found ? null : el('span', { class: 'tag bad', text: 'not found: the server would not start' })))) : el('p', { class: 'warn-text', text: 'The config file lists no folder.' }),
      el('p', { text: 'The config file itself is not changed.' + (folderDirty() ? ' Changes you have not saved are dropped.' : '') }),
    ],
  });
  if (!ok) return;
  F_BUSY = true;
  renderFolders();
  try {
    const d = await api('/admin/folders', { action: 'config' });
    applyFolders(d, true);
    clearSay('foldersAddResult');
    say('foldersResult', d.restart_required ? 'staged' : 'ok', d.restart_required ? 'Done. The config file’s list applies when the server restarts.' : 'Done. The config file’s list is what is running now.', 0);
  } catch (e) {
    say('foldersResult', 'err', errText(e));
    if (e && e.status === 409) loadFolders(); // the config file changed since the page looked: look again
  }
  finally { F_BUSY = false; renderFolders(); }
});
$('foldersAdd').addEventListener('click', () => addFolder($('foldersAddInput').value));
$('foldersAddInput').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); addFolder($('foldersAddInput').value); } });

// ══════════════ This browser and the dashboard key ══════════════
// The card in Settings: which key this browser keeps, "Forget this browser" and
// "Unlink all browsers".
async function renderKeyCard() {
  const rec = await readKey();
  const mark = rec ? rec.mark : '';
  let text;
  if (!rec) text = 'This browser keeps no key now (it was forgotten, perhaps in another tab). This page stays linked until the server restarts; then this browser must be linked again.';
  else if (TAB_KEY) text = `This browser is linked while this tab is open, with key ${mark}. It cannot keep the key (the browser offers no cryptography or no storage for this address), so this browser must be linked again each time you open the dashboard.`;
  else text = `This browser keeps key ${mark} in its own storage for this address. A page cannot read the key out of that storage, and neither can a false page at this address. But the browser writes it into its profile folder on this computer, so a program that runs as you and can read that folder can read it. It proves it holds the key at each start of the server, to get the control token. The key itself is never sent; the control token is never stored.`;
  $('keyState').textContent = text;
  $('keyCommand').textContent = $('linkCommand').textContent;
}
$('keyForget').addEventListener('click', async () => {
  const ok = await confirmDialog({ title: 'Forget this browser?', body: 'The dashboard key is removed from this browser, and this page closes the dashboard. To use the dashboard here again, link this browser again with the key the command prints.', confirm: 'Forget this browser', danger: true });
  if (!ok) return;
  await dropKey();
  CTL_TOKEN = '';
  keptRefused = false;
  linkLost = true;
  lastRenewal = 'nokey';
  stopEvents();
  showLinkView('');
});
// "Unlink all browsers" unlinks this one too: the answer carries no key and no token,
// so nothing can be kept from it. The request goes through api() like every other, so
// a token that is out of date is renewed and the request sent once more.
$('keyNew').addEventListener('click', async () => {
  const ok = await confirmDialog({ title: 'Unlink all browsers?', body: 'A new dashboard key and a new control token are made. Every browser is unlinked, this one too, and every open page stops working at once. To link a browser again, run the command that this page then shows and paste the new key.', confirm: 'Unlink all browsers', danger: true });
  if (!ok) return;
  let d;
  try { d = await api('/admin/dashboard-key', { action: 'new' }); } catch (e) { say('keyResult', 'err', errText(e)); return; }
  if (!d || d.action !== 'new') { say('keyResult', 'err', 'The server did not answer as expected.'); return; }
  // The key this page linked with is dead now: delete it, but only if it is still the
  // one kept (a key another tab stored a moment ago is never deleted).
  await dropKeyIf(linkedMark);
  CTL_TOKEN = '';
  linkLost = true;
  keptRefused = false;
  refusedMark = '';
  lastRenewal = 'unlinked';
  stopEvents();
  stopPolling();
  showLinkView('unlinked');
});

// ══════════════ Linking this browser ══════════════
// Only the link card shows until a key has been accepted. A page opened at an
// address that is not the server's own shows the address card and nothing else.
const APP_PARTS = ['topStatus', 'topActions', 'tabs', 'banners', 'appMain'];
const RESTART_HINT = 'If the key is the one the command just printed, restart the server: its key file was changed while it ran, or it could not save its key; its log says which.';
function showLinkView(why) {
  for (const id of APP_PARTS) $(id).hidden = true;
  $('addressView').hidden = true;
  $('linkView').hidden = false;
  const text = {
    refused: ['The key this browser keeps was not accepted.', ' The dashboard key was probably changed (“Unlink all browsers”), or this is another server. Paste the key the command prints now, or forget the key this browser keeps. ', RESTART_HINT],
    pasteRefused: ['The server did not accept this key.', ' Run the command again and paste the key it prints now. ', RESTART_HINT],
    nokey: ['This browser keeps no key.', ' It was forgotten, perhaps in another tab. Link it again.'],
    unlinked: ['Every browser is unlinked, this one too.', ' Run the command below and paste the new key.'],
    unreachable: ['The server did not answer.', ' This page tries again by itself.'],
    pasteUnreachable: ['The server did not answer.', ' Nothing was kept of what you pasted. Paste the key again once the server runs.'],
  }[why];
  setKids($('linkWhy'), text ? [el('b', { text: text[0] }), ...text.slice(1)] : []);
  $('linkWhy').hidden = !text;
  $('linkForgetRow').hidden = !keptRefused;
}
function showAddressView() {
  for (const id of APP_PARTS) $(id).hidden = true;
  $('linkView').hidden = true;
  $('addressView').hidden = false;
  const a = $('ownLink');
  if (OWN) { a.textContent = OWN + '/dashboard'; a.setAttribute('href', OWN + '/dashboard'); }
  else { a.textContent = 'the address in the server’s log'; a.removeAttribute('href'); }
  $('ownCopy').hidden = !OWN;
}
function showApp() {
  $('linkView').hidden = true;
  $('addressView').hidden = true;
  for (const id of APP_PARTS) $(id).hidden = false;
}
function startApp() {
  if (appStarted) { showApp(); return; }
  appStarted = true;
  showApp();
  showTab(tabFromHash() || (TABS.includes(store('tab')) ? store('tab') : 'overview'));
  loadReady();
  loadOAuth();
  poll();
  loadLogging();
  loadAuth();
  loadFolders();
  restartEvents();
  setPollInterval(POLL_MS);
  renderKeyCard();
}
// This browser was linked again (a key pasted and accepted): go on with the new
// token — start the app, or show it again — without a reload.
function linkedAgain() {
  linkLost = false;
  keptRefused = false;
  lastRenewal = '';
  $('staleToken').hidden = true;
  if (appStarted) { showApp(); restartEvents(); poll(); if (!pollTimer) setPollInterval(POLL_MS); renderKeyCard(); } else startApp();
}
$('linkCommandCopy').addEventListener('click', e => copyText($('linkCommand').textContent, e.currentTarget));
$('ownCopy').addEventListener('click', e => copyText(OWN + '/dashboard', e.currentTarget));
// The paste box: the key, or everything the command printed. Its value is cleared
// the moment it has been read, and the key is imported and the text dropped.
async function linkFromPaste() {
  const box = $('linkInput');
  const pasted = box.value;
  box.value = '';
  const text = keyFrom(pasted);
  if (!text) { say('linkResult', 'err', 'Paste the key the command printed (43 letters, digits, “-” and “_”), or everything it printed.'); return; }
  say('linkResult', 'info', 'Checking…', 0);
  const rec = await makeKeyRec(text);
  const res = await exchangeWith(rec);
  if (res !== 'ok') {
    clearSay('linkResult');
    showLinkView(res === 'refused' ? 'pasteRefused' : 'pasteUnreachable');
    return;
  }
  await keepKey(rec);
  clearSay('linkResult');
  linkedAgain();
}
$('linkSubmit').addEventListener('click', linkFromPaste);
$('linkInput').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); linkFromPaste(); } });
// "Forget it": the key whose proof was refused is removed — only now, and only
// because the person asked, and only if it is still the key that was refused (looked
// at and deleted in one step). If a second tab linked this browser meanwhile, nothing
// is deleted and the key that is kept now is used.
$('linkForget').addEventListener('click', async () => {
  if (await dropKeyIf(refusedMark)) {
    keptRefused = false;
    lastRenewal = 'nokey';
    showLinkView('');
    return;
  }
  lookAgain();
});
// The key this browser keeps may have changed under this page (another tab linked
// it or forgot it). When the link card shows, look at what is kept now: a key that is
// not the one that was refused is tried; a key that is gone says so. Nothing is
// deleted. Done when the tab is looked at again, and when another tab says it stored
// or deleted a key.
async function lookAgain() {
  if (!AT_OWN || !linkLost || $('linkView').hidden) return;
  const rec = await readKey();
  if (!rec) {
    if (keptRefused) { keptRefused = false; lastRenewal = 'nokey'; showLinkView('nokey'); }
    return;
  }
  if (rec.mark === refusedMark) return;
  linkWithKeptKey();
}
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') lookAgain(); });
window.addEventListener('focus', lookAgain);
if (keyChannel) keyChannel.addEventListener('message', lookAgain);

// ══════════════ Start ══════════════
unstore('authPending'); // F5.1: an older version kept the control token here
unstore('dashKey');     // 0.7.3: an earlier build kept the key as text here
// The server's own address is in the page, put there by the server as text. The
// key is linked, kept and used only there.
function readOwnAddress() {
  const text = ($('ownAddress').textContent || '').trim();
  return /^http:\/\/(\d{1,3}(\.\d{1,3}){3}|\[[0-9A-Fa-f:.]+\])(:\d{1,5})?$/.test(text) ? text : '';
}
// Link with the key this browser keeps, if any. A server that does not answer yet
// (it is starting) is asked again in a moment; everything else is shown.
let looking = false, lookTimer = 0;
async function linkWithKeptKey() {
  if (looking) return;
  looking = true;
  clearTimeout(lookTimer);
  let res;
  try { res = await exchange(); } finally { looking = false; }
  if (res === 'ok') { linkedAgain(); return; }
  if (res === 'unreachable') {
    showLinkView('unreachable');
    lookTimer = setTimeout(linkWithKeptKey, 3000);
    return;
  }
  linkLost = true;
  keptRefused = res === 'refused';
  lastRenewal = res;
  showLinkView(res === 'refused' ? 'refused' : '');
}
OWN = readOwnAddress();
// The server writes its address as a browser does (no `:80` for port 80), so it is
// what `location.origin` says.
AT_OWN = !!OWN && location.origin === OWN;
if (AT_OWN) linkWithKeptKey();
else showAddressView();
}
