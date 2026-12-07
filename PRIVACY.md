# PQC Indicator Privacy Policy

_Last updated: December 7, 2026_

PQC Indicator is a Chrome extension that shows whether the HTTPS connection to the site you're on
uses post-quantum cryptography. This policy explains what the extension reads and what it does with it.

## Summary

**PQC Indicator does not collect, sell, share or transmit any of your data.** Everything it reads is
processed inside your browser, on your device, only to show the toolbar indicator and its details panel.
There are no servers, accounts, analytics, tracking, ads or third parties.

## What the extension reads, and why

To show the indicator, the extension uses Chrome's `debugger` API to read the same connection
details that Chrome's DevTools Security panel shows. While it is watching a tab, it reads:

- **The address (URL) of the page** in that tab, to know which site's connection to check.
- **TLS connection details** for the page and for other hosts the page connects to: TLS version,
  key-exchange group, cipher, server signature algorithm, and the certificate chain's issuer,
  subject, expiry and public-key types.
- **Navigation events** (a tab started loading or finished loading a page), to know when to check again.

It does **not** read page content, form entries, passwords, cookies, request or response bodies,
or your browsing history.

## What is stored

- **Per-tab connection details** are kept in `chrome.storage.session`, which lives only in memory.
  A tab's entry is deleted when the tab is closed, and all entries are cleared when Chrome closes.
- **Your settings** (watch all tabs or only when asked, and whether watching is paused) are kept in
  `chrome.storage.local` on your device.

Nothing is synced to your Google account or sent anywhere else.

## Network activity

The extension does not contact any server of its own or any third party. The only network request it
can cause: when Chrome has not reported a page's TLS details (for example, for a page loaded from
cache), the extension asks that page to send one small `HEAD` request to **the same site you are
already visiting**, so Chrome reports the connection details. No data from the extension is included
in that request.

## Permissions

- `debugger`: to read TLS and certificate details, which Chrome offers extensions no other way.
  Chrome shows a "started debugging this browser" bar while this is active.
- `tabs`, `webNavigation` and access to all sites: to know which page each tab is on and when it
  navigates, so the indicator matches the current site.
- `storage`: to keep the per-tab details and your settings described above.

## Changes

If this policy changes, the updated version will be posted at this address with a new date.

## Contact

Questions or concerns: open an issue at
https://github.com/busyliving-kc/pqc-indicator/issues
