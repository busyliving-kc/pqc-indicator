import { verdict } from './pqc.js';

const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const PILL = { pq: 'Post-quantum', strong: 'Strong classical', draft: 'Pre-standard', classical: 'Weak classical', unknown: 'Unknown' };
const pill = cls => `<span class="pill ${cls || 'unknown'}">${PILL[cls] || PILL.unknown}</span>`;
const row = (k, v) => `<div class="row"><span>${esc(k)}</span><span>${v}</span></div>`;

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
render();

async function render() {
  const { state: st, settings } = await chrome.runtime.sendMessage({ type: 'get', tabId: tab.id });
  document.querySelectorAll('input[name=mode]').forEach(r => { r.checked = r.value === settings.mode; });

  let host = ''; try { host = new URL(tab.url).host; } catch {}
  $('host').textContent = host || tab.url || '';
  const scheme = st?.scheme || (tab.url ? new URL(tab.url).protocol : '');
  const attached = !!st?.attached;
  const v = verdict(st?.main || { scheme });
  const showVerdict = attached || v.level === 'insecure' || v.level === 'na';
  $('verdict').textContent = showVerdict ? v.label : (settings.paused ? 'Paused' : 'Not monitoring this tab');
  $('hdr').style.background = showVerdict ? v.color : '#9e9e9e';
  $('hdr').style.color = showVerdict && v.level === 'kem' ? '#212121' : '#fff';

  const m = st?.main || {};
  const actions = [];
  if (/^https?:$/.test(scheme)) {
    if (!attached && settings.paused) actions.push('<p class="note">Watching was paused because Chrome\'s "started debugging this browser" bar was closed. Chrome only shows TLS details to extensions while that bar is up.</p><button id="resume">Resume watching all tabs</button>');
    else if (!attached) actions.push('<button id="inspect">Check this site</button>');
    else actions.push('<button id="reload">Re-check (reload)</button><button id="stop">Stop watching tab</button>');
  }
  if (attached && scheme === 'https:') {
    const roles = n => i => i === 0 ? 'Site' : i === n - 1 && n > 2 ? 'Root' : 'CA';
    const role = roles((m.chain || []).length);
    const chainHtml = (m.chain || []).map((c, i) =>
      `<span class="pill ${c.grade}">${esc(c.key)}</span> ${esc(role(i))}${c.cn ? ': ' + esc(c.cn) : ''}`).join('<br>');
    const hasP256 = (m.chain || []).some(c => c.key === 'P-256');
    $('main').innerHTML =
      row('Key exchange', `${pill(m.kexClass)}<br>${esc(m.group || m.keyExchange || '—')}`) +
      row('Server signature', `${pill(m.sigClass)}<br>${esc(m.sigName || (m.sigCode == null ? 'reload to capture' : m.sigCode))}`) +
      row('Certificate keys', chainHtml || '—') +
      (hasP256 ? '<p class="note warn">This chain uses an ECDSA P-256 key. Chrome intends to stop trusting CA keys using P-256 from March 15, 2027.</p>' : '') +
      row('TLS version', esc(m.protocol || '—')) +
      row('Cipher', esc(m.cipher || '—')) +
      row('Issuer', esc(m.issuer || '—')) +
      '<p class="note"><a href="#" id="guide">What do these algorithms mean? Which are quantum-safe?</a></p>' +
      (m.kexClass === 'pq' && m.sigClass !== 'pq'
        ? '<p class="note">Your session keys are protected against "harvest now, decrypt later". The certificate is still classical, which is normal today: browsers don\'t yet trust ML-DSA certificates from public CAs.</p>' : '') +
      (m.kexClass === 'classical'
        ? '<p class="note">This server negotiated a classical key exchange. Traffic recorded today could be decrypted by a future quantum computer.</p>' : '');
  } else if (!attached && /^https?:$/.test(scheme)) {
    $('main').innerHTML = '<p class="note">Chrome only reveals TLS details to extensions through its debugging interface. Click below to check this site; Chrome will show a "started debugging this browser" bar while it\'s watching.</p>';
  } else {
    $('main').innerHTML = '';
  }
  $('actions').innerHTML = actions.join('');
  $('inspect')?.addEventListener('click', () => send({ type: 'inspect', tabId: tab.id, reload: true }));
  $('reload')?.addEventListener('click', () => send({ type: 'inspect', tabId: tab.id, reload: true }));
  const openGuide = e => {
    e.preventDefault();
    const p = new URLSearchParams();
    if (attached && scheme === 'https:') {
      if (m.group || m.keyExchange) p.set('kex', m.group || m.keyExchange);
      if (m.sigName) p.set('sig', m.sigName);
      const weakest = (m.chain || []).slice().sort((a, b) => ({ classical: 0, unknown: 1, strong: 2, pq: 3 }[a.grade] - { classical: 0, unknown: 1, strong: 2, pq: 3 }[b.grade]))[0];
      if (weakest && weakest.key !== 'unknown') p.set('key', weakest.key);
      if (m.cipher) p.set('cipher', m.cipher);
      p.set('host', host);
    }
    chrome.tabs.create({ url: chrome.runtime.getURL('guide.html') + (p.size ? '?' + p : '') });
  };
  $('guide')?.addEventListener('click', openGuide);
  $('guideAlways')?.addEventListener('click', openGuide);
  $('resume')?.addEventListener('click', () => send({ type: 'resume', tabId: tab.id }));
  $('stop')?.addEventListener('click', () => send({ type: 'stop', tabId: tab.id }));

  const origins = Object.entries(st?.origins || {});
  $('subs').hidden = !attached || origins.length === 0;
  const pqCount = origins.filter(([, o]) => o.kexClass === 'pq').length;
  $('subsSummary').textContent = `Other connections on this page (${pqCount}/${origins.length} origins use ML-KEM)`;
  $('subsTable').innerHTML = origins
    .sort((a, b) => (a[1].kexClass === 'pq') - (b[1].kexClass === 'pq'))
    .map(([o, e]) => `<tr><td>${esc(new URL(o).host)}</td><td>${pill(e.kexClass)}</td><td>${esc(e.group || e.keyExchange)}</td></tr>`).join('');
}

async function send(msg) { await chrome.runtime.sendMessage(msg); setTimeout(render, 1500); render(); }
document.querySelectorAll('input[name=mode]').forEach(r =>
  r.addEventListener('change', () => send({ type: 'setMode', mode: r.value })));
