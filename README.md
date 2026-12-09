# PQC Indicator (Chrome extension)

**Open source** under the [MIT License](LICENSE). The full source is here on GitHub:
read it, audit it, file issues or send pull requests at
[github.com/busyliving-kc/pqc-indicator](https://github.com/busyliving-kc/pqc-indicator).

A toolbar icon and badge that tell you whether the HTTPS connection to the site you're on uses
NIST post-quantum cryptography:

| Badge | Meaning |
|-------|---------|
| **✓** (dark green) | ML-KEM key exchange **and** a post-quantum signature (ML-DSA or SLH-DSA) |
| **!** (amber) | ML-KEM hybrid key exchange (e.g. `X25519MLKEM768`), but the certificate is classical (RSA/ECDSA, not ML-DSA). The S half says how strong: yellow or red |
| **?** (orange) | Pre-standard Kyber (`X25519Kyber768Draft00`), not the final NIST ML-KEM |
| **✗** (red) | Classical key exchange only (e.g. `X25519`, `P-256`) |
| **HTTP** (red) | Not encrypted at all |
| **OFF** (grey) | Paused because Chrome's debugging bar was closed; click Resume in the popup |
| grey | Not monitoring this tab, or not a web page |

The icon itself is split in two: the left half (**K**) is the key exchange and the right half
(**S**) is the server signature. The K half is green (ML-KEM), orange (pre-standard Kyber), red (classical) or grey (unknown).
The S half is graded by the **weakest public key in the certificate chain** (site, intermediate and root):
green for ML-DSA/SLH-DSA, yellow for strong classical keys (ECDSA P-384/P-521, RSA 3072+, Ed448), red for
weak ones (ECDSA P-256, RSA 2048, Ed25519). Chrome intends to stop trusting CA keys using ECDSA P-256 from
March 15, 2027 ([Chrome blog, Dec 2026](https://blog.google/security/keeping-https-connections-safe-in-chrome/)).
The letters sit in the top half of the icon and the badge is a single character, so the badge doesn't hide them.
Hover the icon to see the exact group and signature scheme.

There's also a bundled **algorithm guide** (`guide.html`), linked from the popup, with tables of key
exchange, signature and cipher algorithms marked quantum-safe or not. Opened from a site, it highlights
that site's algorithms.

Click the icon for details: key-exchange group, server signature scheme, any ML-DSA/SLH-DSA
OIDs in the certificate chain, TLS version, cipher, issuer, and a per-origin list of every other
host the page connected to (CDNs, ads, APIs) showing which of those use ML-KEM.

## Install
1. Unzip `pqc-indicator.zip`.
2. Open `chrome://extensions`, turn on **Developer mode** (top right).
3. Click **Load unpacked** and pick the unzipped folder.
4. Pin the extension (puzzle-piece icon → pin).

## How it works, and the one catch
Chrome gives extensions no normal API for TLS details (Firefox has `getSecurityInfo`; Chrome
doesn't). The only way in is the `chrome.debugger` API, which reads the same data DevTools'
Security panel shows: `Security.visibleSecurityStateChanged` for the page's key-exchange group and
certificate chain, and `Network.responseReceived` → `securityDetails` for every connection,
including `serverSignatureAlgorithm`.

Because of this, **Chrome shows a "PQC Indicator started debugging this browser" bar** while it's
watching. That's a Chrome safety feature and can't be hidden by the extension.
- *Watch all tabs* (default): attaches to every http(s) tab automatically.
- *Only when I ask*: nothing is attached until you click **Check this site** in the popup.
- Closing Chrome's bar (Cancel or X) detaches the extension from every tab. The icon then shows a
  grey **OFF** badge; open the popup and click **Resume watching all tabs** to turn it back on.
- While attached, opening DevTools on that tab still works.

Some page loads produce no TLS data Chrome reports: tabs already open when the extension starts,
back/forward-cache restores, cached pages and service-worker-served pages. In those cases the
extension has the page make one small `HEAD` request to its own origin (bypassing the service worker)
and reads the TLS details from that. Third-party connections still only show up for requests made
after the extension started watching.

## What "PQ" can and can't tell you
- **Key exchange (ML-KEM, FIPS 203)** is what's deployed today. Chrome offers `X25519MLKEM768`
  by default, so a green **K** means the server chose it. Cloudflare, Google and many CDNs do.
- **Signatures (ML-DSA FIPS 204 / SLH-DSA FIPS 205)**: public websites essentially all still use
  RSA/ECDSA certificates. Chrome has said it plans to move to Merkle Tree Certificates rather than
  add ML-DSA X.509 certs to its root store, so expect a red **S** and an amber **!** badge on real sites for now. The
  detector checks both the TLS signature scheme code points (`mldsa44/65/87`, 0x0904–0x0906)
  and NIST signature OIDs (2.16.840.1.101.3.4.3.17–.31) inside the certificate chain.
- The result describes *your* connection: it depends on both the server and your Chrome
  (e.g. `chrome://flags` overrides, enterprise policy `PostQuantumKeyAgreementEnabled`).

## Privacy
Everything runs locally in your browser. The extension collects nothing, sends nothing to any server,
and has no analytics. See [PRIVACY.md](PRIVACY.md) for the full policy.

## Files
`manifest.json`, `background.js` (debugger hooks, state, badge), `pqc.js` (classification logic),
`popup.html/.css/.js` (details panel), `guide.html/.css/.js` (algorithm guide), `icons/`.

## Good test sites
- https://pq.cloudflareresearch.com/ (ML-KEM)
- https://www.google.com/ (ML-KEM)
- Many smaller/self-hosted sites will show **NO**.
