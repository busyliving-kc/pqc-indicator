// Highlight the rows that match the algorithms of the site the popup was opened from.
const norm = s => String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
const q = new URLSearchParams(location.search);
const site = { kex: q.get('kex'), key: q.get('key'), sig: q.get('sig'), cipher: q.get('cipher') };
let keyHit = false;
const parts = [];
for (const [kind, val] of Object.entries(site)) {
  if (!val || (kind === 'sig' && keyHit)) continue;
  const n = norm(val);
  const section = { kex: 0, key: 1, sig: 1, cipher: 2 }[kind];
  const rows = [...document.querySelectorAll('section')[section].querySelectorAll('tr[data-m]')];
  // exact token match first, then prefix match (e.g. "ecdsa" family)
  const hit = rows.find(r => r.dataset.m.split(' ').includes(n)) ||
              rows.find(r => r.dataset.m.split(' ').some(t => n.startsWith(t)));
  if (hit) hit.classList.add('hit');
  if (kind === 'key' && hit) keyHit = true;
  parts.push(`${{ kex: 'Key exchange', key: 'Weakest certificate key', sig: 'Handshake signature', cipher: 'Cipher' }[kind]}: <b>${val.replace(/[<>&]/g, '')}</b>${hit ? ' (' + hit.querySelector('.tag').outerHTML + ')' : ''}`);
}
if (parts.length) {
  const host = q.get('host');
  document.getElementById('yoursiteText').innerHTML = (host ? `<b>${host.replace(/[<>&]/g, '')}</b><br>` : '') + parts.join('<br>');
  document.getElementById('yoursite').hidden = false;
  document.querySelector('tr.hit')?.scrollIntoView({ block: 'center' });
}
