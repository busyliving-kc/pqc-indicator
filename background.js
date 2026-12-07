import { classifyKex, classifySig, analyzeChain, sigSchemeName, verdict, CLASS_COLORS } from './pqc.js';

const CDP = '1.3';
const DEFAULTS = { mode: 'auto', paused: false }; // 'auto' = watch every tab, 'manual' = only tabs you ask for

// ---------- state (kept in storage.session so it survives service-worker restarts) ----------
const key = id => `tab:${id}`;
async function getState(tabId) {
  const r = await chrome.storage.session.get(key(tabId));
  return r[key(tabId)] || null;
}
async function setState(tabId, st) {
  await chrome.storage.session.set({ [key(tabId)]: st });
  await paint(tabId, st);
}
function freshState(url) {
  let scheme = '', origin = '';
  try { const u = new URL(url); scheme = u.protocol; origin = u.origin; } catch {}
  return { url, scheme, origin, main: { scheme }, origins: {}, attached: false, updated: Date.now() };
}
async function getSettings() {
  return { ...DEFAULTS, ...(await chrome.storage.local.get(Object.keys(DEFAULTS))) };
}
// Auto-watching is on unless the user picked manual mode or closed Chrome's debugging bar.
async function autoOn() { const s = await getSettings(); return s.mode === 'auto' && !s.paused; }

// Serialise updates per tab so concurrent CDP events don't clobber each other.
const locks = new Map();
function withTab(tabId, fn) {
  const prev = locks.get(tabId) || Promise.resolve();
  const next = prev.then(async () => {
    const st = await getState(tabId);
    const out = await fn(st);
    if (out) await setState(tabId, out);
  }).catch(e => console.warn('PQC', e));
  locks.set(tabId, next);
  return next;
}

// ---------- icon / badge ----------
// Split icon: left half = key exchange ("K"), right half = signature ("S").
function drawIcon(size, leftColor, rightColor = leftColor) {
  const c = new OffscreenCanvas(size, size);
  const g = c.getContext('2d');
  const r = size * 0.22, half = size / 2;
  g.save();
  g.beginPath(); g.roundRect(0, 0, size, size, r); g.clip();
  g.fillStyle = leftColor; g.fillRect(0, 0, half, size);
  g.fillStyle = rightColor; g.fillRect(half, 0, size - half, size);
  g.restore();
  {
    g.fillStyle = '#fff';
    g.fillRect(half - Math.max(1, size / 32) / 2, 0, Math.max(1, size / 32), size); // divider
  }
  g.fillStyle = '#fff';
  g.font = `bold ${Math.round(size * 0.5)}px system-ui, sans-serif`;
  g.textAlign = 'center'; g.textBaseline = 'middle';
  g.fillText('K', size * 0.26, size * 0.34);
  g.fillText('S', size * 0.75, size * 0.34);
  return g.getImageData(0, 0, size, size);
}
async function paint(tabId, st) {
  const v = st && st.attached !== false ? verdict(st.main) : verdict(st ? { scheme: st.scheme } : null);
  const monitoring = st && st.attached;
  const { mode, paused } = await getSettings();
  const why = paused ? 'paused (Chrome\'s debugging bar was closed). Click to resume.'
    : mode === 'manual' ? 'not watching this tab. Click "Check this site".' : 'not watching this tab';
  const color = monitoring || v.level === 'insecure' ? v.color : '#9e9e9e';
  const m = st?.main || {};
  const tls = monitoring && m.scheme === 'https:';
  const left = tls ? CLASS_COLORS[m.kexClass || 'unknown'] : color;
  const right = tls ? CLASS_COLORS[m.sigClass || 'unknown'] : color;
  const tip = tls ? `\nKey exchange: ${m.group || m.keyExchange || '?'} (${m.kexClass || '?'})\nSignature: ${m.sigName || '?'}${m.chain ? ' · chain keys: ' + m.chain.map(c => c.key).join(', ') : ''} (${m.sigClass || '?'})` : '';
  try {
    await chrome.action.setIcon({ tabId, imageData: { 16: drawIcon(16, left, right), 32: drawIcon(32, left, right) } });
    await chrome.action.setBadgeText({ tabId, text: monitoring || v.level === 'insecure' ? v.badge : (paused ? 'OFF' : '') });
    await chrome.action.setBadgeBackgroundColor({ tabId, color });
    await chrome.action.setBadgeTextColor?.({ tabId, color: v.level === 'kem' && monitoring ? '#000000' : '#ffffff' });
    await chrome.action.setTitle({ tabId, title: `PQC Indicator: ${monitoring ? v.label : (v.level === 'insecure' ? v.label : why)}${tip}` });
  } catch { /* tab closed */ }
}

// ---------- debugger attach ----------
function inspectable(url) { return /^https?:/i.test(url || ''); }

async function attach(tabId) {
  const target = { tabId };
  try {
    await chrome.debugger.attach(target, CDP);
  } catch (e) {
    if (!/already attached/i.test(String(e?.message))) return false;
  }
  try {
    await chrome.debugger.sendCommand(target, 'Network.enable', {});
    await chrome.debugger.sendCommand(target, 'Security.enable', {}); // emits current state immediately
  } catch (e) { console.warn('PQC enable failed', e); }
  await withTab(tabId, async st => {
    if (!st) { const t = await chrome.tabs.get(tabId); st = freshState(t.url); }
    st.attached = true;
    return st;
  });
  scheduleProbe(tabId);
  ensureChain(tabId);
  return true;
}

// Some page loads produce no TLS event we can see: tabs that were already open when the
// extension started, back/forward-cache restores, and pages served from cache. In those cases
// ask the page itself to make one tiny same-origin HEAD request; it goes over the tab's normal
// connection pool, so Network.responseReceived reports the real TLS details.
const probeTimers = new Map();
function scheduleProbe(tabId, delay = 1200) {
  clearTimeout(probeTimers.get(tabId));
  probeTimers.set(tabId, setTimeout(() => probe(tabId), delay));
}
async function probe(tabId, attempt = 0) {
  probeTimers.delete(tabId);
  const st = await getState(tabId);
  if (!st?.attached || st.scheme !== 'https:' || (st.main.group || st.main.keyExchange)) return;
  const target = { tabId };
  try {
    // Bypass the site's service worker for this one request, otherwise a SW-served response
    // carries no TLS details. Switched straight back off afterwards.
    await chrome.debugger.sendCommand(target, 'Network.setBypassServiceWorker', { bypass: true }).catch(() => {});
    await chrome.debugger.sendCommand(target, 'Runtime.evaluate', {
      expression: `fetch(location.origin + '/', { method: 'HEAD', cache: 'no-store', redirect: 'manual' }).then(() => 0, () => 0)`,
      awaitPromise: true, timeout: 8000
    });
  } catch { /* page navigated away or detached */ }
  finally {
    await chrome.debugger.sendCommand(target, 'Network.setBypassServiceWorker', { bypass: false }).catch(() => {});
  }
  if (attempt < 2) setTimeout(() => probe(tabId, attempt + 1), 2500);
}

async function detach(tabId) {
  try { await chrome.debugger.detach({ tabId }); } catch {}
  await withTab(tabId, async st => st && { ...st, attached: false });
}

async function maybeAttach(tab) {
  if (!tab || tab.id == null || !inspectable(tab.url || tab.pendingUrl)) return;
  if (await autoOn()) await attach(tab.id);
}

// ---------- navigation ----------
chrome.webNavigation.onBeforeNavigate.addListener(async d => {
  if (d.frameId !== 0 || d.documentLifecycle === 'prerender') return;
  let attached = false;
  await withTab(d.tabId, async prev => {
    attached = !!prev?.attached;
    const st = freshState(d.url);
    st.attached = attached;
    return st;
  });
  if (!attached && inspectable(d.url) && await autoOn()) await attach(d.tabId);
});

// The committed URL is the real page after any redirects (e.g. cloudflare.com -> www.cloudflare.com),
// so re-point the tab's state at it and fill in whatever we already saw for that origin.
chrome.webNavigation.onCommitted.addListener(async d => {
  if (d.frameId !== 0 || d.documentLifecycle === 'prerender') return;
  await withTab(d.tabId, async st => {
    if (!st) return null;
    const next = freshState(d.url);
    if (next.origin !== st.origin) {
      st.url = next.url; st.scheme = next.scheme; st.origin = next.origin;
      st.main = { scheme: next.scheme };
    } else st.url = d.url;
    refreshMain(st);
    return st;
  });
  scheduleProbe(d.tabId);
  ensureChain(d.tabId);
});
chrome.webNavigation.onCompleted.addListener(d => { if (d.frameId === 0) { scheduleProbe(d.tabId, 300); ensureChain(d.tabId); } });

chrome.tabs.onCreated.addListener(maybeAttach);
chrome.tabs.onRemoved.addListener(id => { chrome.storage.session.remove(key(id)); locks.delete(id); });

chrome.debugger.onDetach.addListener(async (source, reason) => {
  if (source.tabId == null) return;
  await withTab(source.tabId, async st => st && { ...st, attached: false, detachReason: reason });
  // Chrome drops the debugger when a tab switches to a special viewer, e.g. its built-in PDF viewer.
  // The tab is still there, so re-attach and re-probe.
  if (reason === 'target_closed') {
    setTimeout(async () => {
      try {
        const t = await chrome.tabs.get(source.tabId);
        if (inspectable(t.url) && await autoOn()) await attach(t.id);
      } catch { /* tab really closed */ }
    }, 500);
  }
  // User clicked Cancel or X on Chrome's debugging bar (this detaches every tab): pause
  // auto-watching and show OFF on the icon, until they press Resume in the popup.
  if (reason === 'canceled_by_user') {
    await chrome.storage.local.set({ paused: true });
    for (const t of await chrome.tabs.query({})) await paint(t.id, await getState(t.id));
  }
});

// ---------- building the page's verdict ----------
// st.origins[origin] holds the latest TLS details per origin; st.main is the top-level page's view:
// key exchange from the page's origin, plus the certificate chain (key types) for that origin.
function refreshMain(st) {
  const o = st.origins[st.origin];
  const m = st.main || (st.main = {});
  m.scheme = st.scheme;
  if (o) {
    for (const k of ['protocol', 'keyExchange', 'group', 'cipher', 'issuer']) if (!m[k] && o[k]) m[k] = o[k];
    if (m.sigCode == null && o.sigCode != null) { m.sigCode = o.sigCode; m.sigName = o.sigName; }
  }
  m.kexClass = classifyKex(m.group, m.keyExchange);
  m.sigClass = classifySig(m.sigCode, m.chain);
}

// Fetch the certificate chain for the page's origin if we don't have it yet.
const chainInFlight = new Set();
async function ensureChain(tabId, fromOrigin) {
  if (chainInFlight.has(tabId)) return;
  const st = await getState(tabId);
  if (!st?.attached || st.scheme !== 'https:' || st.main?.chain) return;
  const origin = st.origin;
  if (fromOrigin && fromOrigin !== origin) return;
  chainInFlight.add(tabId);
  try {
    const r = await chrome.debugger.sendCommand({ tabId }, 'Network.getCertificate', { origin });
    const chain = analyzeChain(r?.tableNames);
    if (!chain) return;
    await withTab(tabId, async s => {
      if (!s || s.origin !== origin) return null;
      s.main.chain = chain;
      refreshMain(s);
      return s;
    });
  } catch { /* not available yet */ }
  finally { chainInFlight.delete(tabId); }
}

// ---------- CDP events ----------
chrome.debugger.onEvent.addListener((source, method, params) => {
  const tabId = source.tabId;
  if (tabId == null) return;

  if (method === 'Security.visibleSecurityStateChanged') {
    const c = params?.visibleSecurityState?.certificateSecurityState;
    if (!c) return;
    withTab(tabId, async st => {
      if (!st || st.scheme !== 'https:') return null;
      const m = st.main;
      Object.assign(m, stripNulls({
        protocol: c.protocol, keyExchange: c.keyExchange, group: c.keyExchangeGroup,
        cipher: c.cipher, issuer: c.issuer, subject: c.subjectName, validTo: c.validTo
      }));
      const chain = analyzeChain(c.certificate);
      if (chain) m.chain = chain;
      refreshMain(st);
      st.updated = Date.now();
      return st;
    });
    return;
  }

  if (method === 'Network.responseReceived') {
    const resp = params.response;
    const sd = resp?.securityDetails;
    if (!sd) return;
    let origin;
    try { origin = new URL(resp.url).origin; } catch { return; }
    withTab(tabId, async st => {
      if (!st) return null;
      const entry = {
        protocol: sd.protocol,
        keyExchange: sd.keyExchange,
        group: sd.keyExchangeGroup || null,
        cipher: sd.cipher,
        sigCode: sd.serverSignatureAlgorithm ?? null,
        sigName: sigSchemeName(sd.serverSignatureAlgorithm),
        issuer: sd.issuer
      };
      entry.kexClass = classifyKex(entry.group, entry.keyExchange);
      entry.sigClass = classifySig(entry.sigCode, null);
      const existing = st.origins[origin];
      st.origins[origin] = { ...entry, requests: (existing?.requests || 0) + 1 };
      if (origin === st.origin) {
        if (params.type === 'Document') {         // fresh page load: these details win
          Object.assign(st.main, stripNulls(entry));
          if (entry.sigCode != null) { st.main.sigCode = entry.sigCode; st.main.sigName = entry.sigName; }
        }
        refreshMain(st);
      }
      st.updated = Date.now();
      return st;
    }).then(() => ensureChain(tabId, origin));
  }
});
function stripNulls(o) { return Object.fromEntries(Object.entries(o || {}).filter(([, v]) => v != null && v !== '')); }

// ---------- popup messages ----------
chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  (async () => {
    if (msg.type === 'get') {
      const st = await getState(msg.tabId);
      reply({ state: st, settings: await getSettings() });
    } else if (msg.type === 'inspect') {
      const ok = await attach(msg.tabId);
      if (ok && msg.reload) await chrome.tabs.reload(msg.tabId, { bypassCache: true });
      reply({ ok });
    } else if (msg.type === 'stop') {
      await detach(msg.tabId); reply({ ok: true });
    } else if (msg.type === 'resume') {
      await chrome.storage.local.set({ paused: false });
      for (const t of await chrome.tabs.query({})) await maybeAttach(t);
      reply({ ok: true });
    } else if (msg.type === 'setMode') {
      await chrome.storage.local.set({ mode: msg.mode, paused: false, modeChosen: true });
      if (msg.mode === 'auto') {
        for (const t of await chrome.tabs.query({})) await maybeAttach(t);
      } else {
        for (const t of await chrome.debugger.getTargets()) if (t.attached && t.tabId != null) await detach(t.tabId);
      }
      reply({ ok: true });
    }
  })();
  return true;
});

// ---------- startup ----------
async function init() {
  if (!(await autoOn())) return;
  for (const t of await chrome.tabs.query({})) await maybeAttach(t);
}
chrome.runtime.onInstalled.addListener(async () => {
  // Earlier versions silently switched to manual mode when Chrome's debugging bar was closed.
  // Undo that unless the user picked manual mode themselves.
  const { modeChosen } = await chrome.storage.local.get('modeChosen');
  if (!modeChosen) await chrome.storage.local.set({ mode: 'auto', paused: false });
  await init();
});
chrome.runtime.onStartup.addListener(init);
