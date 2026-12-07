// Classification helpers shared by the service worker and the popup.

// TLS SignatureScheme code points (IANA registry + draft-ietf-tls-mldsa).
export const SIG_SCHEMES = {
  0x0201: 'rsa_pkcs1_sha1', 0x0203: 'ecdsa_sha1',
  0x0401: 'rsa_pkcs1_sha256', 0x0501: 'rsa_pkcs1_sha384', 0x0601: 'rsa_pkcs1_sha512',
  0x0403: 'ecdsa_secp256r1_sha256', 0x0503: 'ecdsa_secp384r1_sha384', 0x0603: 'ecdsa_secp521r1_sha512',
  0x0804: 'rsa_pss_rsae_sha256', 0x0805: 'rsa_pss_rsae_sha384', 0x0806: 'rsa_pss_rsae_sha512',
  0x0807: 'ed25519', 0x0808: 'ed448',
  0x0809: 'rsa_pss_pss_sha256', 0x080a: 'rsa_pss_pss_sha384', 0x080b: 'rsa_pss_pss_sha512',
  0x0904: 'mldsa44', 0x0905: 'mldsa65', 0x0906: 'mldsa87'
};
const PQ_SIG_CODES = new Set([0x0904, 0x0905, 0x0906]);

// NIST OIDs under 2.16.840.1.101.3.4.3 (sigAlgs arc): last arc byte -> name.
// ML-DSA (FIPS 204): .17-.19; SLH-DSA (FIPS 205): .20-.31.
const PQ_SIG_OIDS = {
  0x11: 'ML-DSA-44', 0x12: 'ML-DSA-65', 0x13: 'ML-DSA-87',
  0x14: 'SLH-DSA-SHA2-128s', 0x15: 'SLH-DSA-SHA2-128f', 0x16: 'SLH-DSA-SHA2-192s', 0x17: 'SLH-DSA-SHA2-192f',
  0x18: 'SLH-DSA-SHA2-256s', 0x19: 'SLH-DSA-SHA2-256f', 0x1a: 'SLH-DSA-SHAKE-128s', 0x1b: 'SLH-DSA-SHAKE-128f',
  0x1c: 'SLH-DSA-SHAKE-192s', 0x1d: 'SLH-DSA-SHAKE-192f', 0x1e: 'SLH-DSA-SHAKE-256s', 0x1f: 'SLH-DSA-SHAKE-256f'
};
// DER encoding prefix of OID 2.16.840.1.101.3.4.3.x : 06 09 60 86 48 01 65 03 04 03 xx
const OID_PREFIX = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

export function sigSchemeName(code) {
  if (code == null) return null;
  return SIG_SCHEMES[code] || `0x${code.toString(16).padStart(4, '0')}`;
}

export function classifyKex(group, keyExchange) {
  const g = `${group || ''} ${keyExchange || ''}`;
  if (/ML-?KEM/i.test(g)) return 'pq';          // X25519MLKEM768, SecP256r1MLKEM768, MLKEM1024 ...
  if (/Kyber/i.test(g)) return 'draft';         // pre-standard X25519Kyber768Draft00
  if (!group && !keyExchange) return 'unknown';
  return 'classical';
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Returns the PQ signature algorithm names found in one DER certificate.
export function findPqOidsInDer(bytes) {
  const found = new Set();
  outer: for (let i = 0; i + OID_PREFIX.length < bytes.length; i++) {
    for (let j = 0; j < OID_PREFIX.length; j++) if (bytes[i + j] !== OID_PREFIX[j]) continue outer;
    const name = PQ_SIG_OIDS[bytes[i + OID_PREFIX.length]];
    if (name) found.add(name);
  }
  return [...found];
}

// ---------- minimal DER reader: enough to find each certificate's public key ----------
function tlv(b, i) {
  const tag = b[i]; let len = b[i + 1], p = i + 2;
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let k = 0; k < n; k++) len = len * 256 + b[p++]; }
  return { tag, start: p, end: p + len };
}
function children(b, node) {
  const out = []; let i = node.start;
  while (i < node.end) { const c = tlv(b, i); out.push(c); i = c.end; }
  return out;
}
const hex = (b, n) => Array.from(b.subarray(n.start, n.end), x => x.toString(16).padStart(2, '0')).join('');
const KEY_OIDS = {
  '2a864886f70d010101': 'RSA', '2a864886f70d01010a': 'RSA',
  '2a8648ce3d0201': 'EC', '2b6570': 'Ed25519', '2b6571': 'Ed448'
};
const CURVES = { '2a8648ce3d030107': 'P-256', '2b81040022': 'P-384', '2b81040023': 'P-521' };
function bitLength(b, n) {
  let i = n.start; while (i < n.end && b[i] === 0) i++;
  if (i >= n.end) return 0;
  return (n.end - i - 1) * 8 + (32 - Math.clz32(b[i]));
}
function cnOf(b, name) {
  // last CN in the Name (RDNSequence)
  let cn = null;
  for (const rdn of children(b, name)) for (const atv of children(b, rdn)) {
    const [oid, val] = children(b, atv);
    if (oid && hex(b, oid) === '550403') cn = new TextDecoder().decode(b.subarray(val.start, val.end));
  }
  return cn;
}
// Returns { key: 'P-256' | 'P-384' | 'RSA-2048' | 'ML-DSA-65' | ..., cn, pqSigs: [...] }
export function parseCert(bytes) {
  const out = { key: 'unknown', cn: null, pqSigs: findPqOidsInDer(bytes) };
  try {
    const cert = tlv(bytes, 0);
    const tbs = children(bytes, cert)[0];
    let f = children(bytes, tbs);
    if (f[0].tag === 0xa0) f = f.slice(1);              // explicit version
    out.cn = cnOf(bytes, f[4]);                           // subject
    const [alg, bits] = children(bytes, f[5]);           // subjectPublicKeyInfo
    const [oid, params] = children(bytes, alg);
    const oh = hex(bytes, oid);
    const pq = oh.startsWith('608648016503040') && PQ_SIG_OIDS[bytes[oid.end - 1]];
    if (pq) out.key = pq;
    else if (KEY_OIDS[oh] === 'EC') out.key = (params && CURVES[hex(bytes, params)]) || 'EC';
    else if (KEY_OIDS[oh] === 'RSA') {
      const inner = tlv(bytes, bits.start + 1);           // skip unused-bits byte
      const [mod] = children(bytes, inner);
      out.key = `RSA-${Math.round(bitLength(bytes, mod) / 1024) * 1024}`;
    } else if (KEY_OIDS[oh]) out.key = KEY_OIDS[oh];
  } catch { /* leave unknown */ }
  return out;
}

// Grade one public key. pq = NIST PQ; strong = classical but CNSA 1.0-level (P-384, P-521,
// RSA >= 3072, Ed448); classical = weak/being distrusted (P-256, RSA < 3072, Ed25519).
export function gradeKey(k) {
  if (!k || k === 'unknown' || k === 'EC') return 'unknown';
  if (/^(ML|SLH)-DSA/.test(k)) return 'pq';
  if (k === 'P-384' || k === 'P-521' || k === 'Ed448') return 'strong';
  const rsa = /^RSA-(\d+)/.exec(k);
  if (rsa) return +rsa[1] >= 3072 ? 'strong' : 'classical';
  return 'classical';
}

// certs: array of base64 DER (leaf first). Returns [{ key, cn, grade, pqSigs }].
export function analyzeChain(certs) {
  if (!Array.isArray(certs) || !certs.length) return null;
  return certs.map(c => {
    try { const r = parseCert(b64ToBytes(c)); return { ...r, grade: gradeKey(r.key) }; }
    catch { return { key: 'unknown', cn: null, grade: 'unknown', pqSigs: [] }; }
  });
}

const RANK = { classical: 0, unknown: 1, strong: 2, pq: 3 };
// Signature grade = weakest key in the chain (Chrome distrusts a chain with any P-256 CA key).
// Falls back to the TLS handshake signature scheme when the chain isn't available.
export function classifySig(sigCode, chain) {
  if (PQ_SIG_CODES.has(sigCode) && (!chain || chain.every(c => c.grade === 'pq'))) return 'pq';
  if (chain && chain.length) {
    let worst = 'pq';
    for (const c of chain) if (RANK[c.grade] < RANK[worst]) worst = c.grade;
    return worst;
  }
  if (sigCode == null) return 'unknown';
  if (sigCode === 0x0503 || sigCode === 0x0603 || sigCode === 0x0808) return 'strong';
  if (PQ_SIG_CODES.has(sigCode)) return 'pq';
  return 'classical';
}

// Overall verdict for the badge/icon.
export function verdict(main) {
  if (!main) return { level: 'unknown', badge: '', color: '#9e9e9e', label: 'No data yet' };
  if (main.scheme === 'http:') return { level: 'insecure', badge: 'HTTP', color: '#c62828', label: 'Not encrypted (plain HTTP)' };
  if (main.scheme !== 'https:') return { level: 'na', badge: '', color: '#9e9e9e', label: 'Not a web page' };
  const k = main.kexClass, s = main.sigClass;
  if (k === 'pq' && s === 'pq') return { level: 'full', badge: '✓', color: '#1b5e20', label: 'ML-KEM key exchange + PQ signature' };
  if (k === 'pq' && s === 'strong') return { level: 'kem', badge: '!', color: '#f9a825', label: 'ML-KEM key exchange; certificate keys are strong but classical (not ML-DSA)' };
  if (k === 'pq') return { level: 'kem', badge: '!', color: '#f9a825', label: 'ML-KEM key exchange, but the certificate chain uses weak classical keys (e.g. ECDSA P-256)' };
  if (k === 'draft') return { level: 'draft', badge: '?', color: '#ef6c00', label: 'Pre-standard Kyber key exchange (not NIST ML-KEM)' };
  if (k === 'classical') return { level: 'classical', badge: '✗', color: '#c62828', label: 'Classical only (no post-quantum)' };
  return { level: 'unknown', badge: '…', color: '#9e9e9e', label: 'Waiting for TLS details (reload the page)' };
}

// Colors for the two halves of the toolbar icon: left = key exchange, right = signature.
export const CLASS_COLORS = { pq: '#2e7d32', strong: '#f9a825', draft: '#ef6c00', classical: '#c62828', unknown: '#9e9e9e' };
