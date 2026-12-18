# PermAudit — WebExtension Security & Permission Auditor

[![PermAudit CI](https://github.com/zenith-varadan/permaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/zenith-varadan/permaudit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Offline, zero-permission Manifest V3 extension and Node.js static-analysis auditor for WebExtensions.  
Parses extension manifests, HTML entry points, and JavaScript sources with Acorn AST analysis to verify declared permissions against code evidence, narrow broad host patterns, and flag potential data exfiltration.

**Version:** 1.2.0  
**License:** [MIT](LICENSE)  
**Node.js requirement:** ≥ 20.0.0  
**Safety guarantee:** 100% static analysis. Analyzed code is **never executed**, PermAudit requests **zero required browser permissions** (only optional store-host access when you explicitly click **Fetch & Audit Public Package** in the Public Store tab), and local audits make zero network requests.

---

## UI Previews

| Full Tab Security Dashboard | Public Store Extension Analyzer |
|---|---|
| ![PermAudit Full Tab Dashboard](.github/assets/preview-full-tab.png) | ![PermAudit Public Store Analyzer](.github/assets/preview-store-tab.png) |

---

## Loading the Extension Locally

### Firefox (`about:debugging`)
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **"Load Temporary Add-on..."**.
3. Select `extension/manifest.json` (or install `dist/permaudit-1.2.0.xpi` from the GitHub Releases page).
4. Click the **PermAudit** toolbar icon for compact popup mode, or click the **Open Tab Mode** button for the full-screen dashboard.

### Chrome / Brave / Edge (`Load unpacked`)
1. Open `chrome://extensions`, `brave://extensions`, or `edge://extensions` and enable **Developer mode**.
2. Click **"Load unpacked"** and select the `extension/` folder (note: Chrome/Brave ignore Firefox's `browser_specific_settings` key safely).

---

## Core Capabilities

1. **In-Memory `.xpi` / `.crx` / `.zip` & Local Folder Auditing:**
   - Drag and drop `.xpi`, `.crx` (Chrome CRX2/CRX3), or `.zip` packages, or select unpacked extension folders/files directly in the **Local folder** tab.
   - Runs inside a dedicated Web Worker (`extension/analyzer.worker.js`) with a 60-second watchdog timeout and zip-bomb caps (max 20,000 entries, 100 MB uncompressed, 10 MB per JS file).
2. **Public Extension Store Analyzer (`Public Store` tab & `--store` CLI):**
   - Inspect public **Firefox Add-ons (AMO)** URLs/slugs/IDs, **Chrome Web Store** URLs/32-char IDs, **Microsoft Edge Add-ons** URLs/`edge:` IDs, **Opera Add-ons** URLs, or direct `.xpi`/`.crx`/`.zip` package links across Firefox, Chrome, Brave, and Edge without installing them.
   - Automatically resolves localized `__MSG_...__` extension names from `_locales/*/messages.json` and falls back cleanly from CWS 204 to Microsoft Edge for shared 32-char Chromium IDs.
3. **Threat-Driven Security Profile & Prioritized Findings:**
   - Computes a `0–100` threat score (`Safe`, `Low`, `Risky`, `Mid-Critical`, `Critical`) strictly from real threat severity across Permissions, Host Scope, Data Leak, and Injection — normal supported API calls add `0` risk points.
   - Surfaces a prioritized **Critical → Mid-Critical → Risky** threat list and defaults the code evidence table to **Risky Only** (with a one-click **All APIs** toggle), hiding routine normal calls unless requested.
   - Flags `potentially-unused`, `supported-by-detected-usage`, `detected-usage-not-declared`, and `unmapped-api` across MV2/MV3 namespaces (`offscreen`, `sidePanel`, `tabGroups`, `userScripts`, `debugger`, `cookies`, `history`, etc.).
   - Applies contextual rules for `tabs` (reading `url`/`title`/`favIconUrl` or `captureVisibleTab`), `webRequestBlocking` (`'blocking'` flag), `clipboardRead`/`clipboardWrite`, `geolocation`, and `unlimitedStorage`/`background`.
4. **Alias, Destructuring, Cross-File & Bundle Resilience:**
   - Resolves namespace aliases (`const b = browser`), reassigned aliases (`let api; api = browser`), chained aliases, conditional/IIFE polyfills (`(() => browser || chrome)()`), global wrappers (`window.browser`, `globalThis.browser`), destructured namespaces/methods, optional chaining (`browser?.cookies`), folded string constants, and ES module / CommonJS cross-file exports & multi-hop relays.
   - Fast-filters unmistakable large (>100 KB) third-party vendor libraries and flags dynamic lookups (`browser[ns][method]()`) honestly as `uncertain`.
5. **Host Attack Surface & Toxic Injection Protection:**
   - Separates MV2/MV3 API permissions from host patterns (`<all_urls>`, `host_permissions`), inspects `content_scripts`, `externally_connectable`, and `web_accessible_resources`, and narrows broad hosts safely from observed static URLs.
   - Detects dynamic dangerous sinks (`eval()`, `new Function()`, string timers, dynamic `.innerHTML` / `.outerHTML` / `insertAdjacentHTML` / `createContextualFragment` / `document.write`, `executeScript({ code })`, wildcard `postMessage('*')`, and remote/inline HTML `<script>` tags) while skipping harmless static HTML template literals.
6. **Malicious Exfiltration Co-Occurrence & Offline Reports:**
   - Flags intra-file and cross-file/message-passing flows where sensitive API reads (`cookies`, `history`, `bookmarks`, `topSites`, `identity`) connect to outbound network sinks (`fetch`, wrapped/aliased `fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`), while treating routine extension `storage` + `fetch()` syncing calmly as low advisory caution.
   - Export deterministic JSON, standalone HTML, and executive PDF 1.4 reports directly from the UI or CLI (`--html`, `--pdf`) with `Risky & Sensitive API Calls` prioritized and routine calls summarized.

---

## Commands

```sh
# Install dependencies
npm install

# Run unit & integration tests
npm test

# Run Playwright browser UI end-to-end tests
npm run test:ui

# Run the 36-fixture evaluation benchmark vs grep and Mozilla addons-linter
npm run eval

# Build distributable packages (dist/permaudit-1.2.0.zip and .xpi)
npm run package

# Analyze a folder, .xpi/.crx/.zip archive, or public store extension via CLI
node src/cli.js fixtures/F-11-exfiltration --html --pdf
node src/cli.js --store https://addons.mozilla.org/firefox/addon/ublock-origin/ --html --pdf
```

---

## Evaluation Summary (`npm run eval`)

Benchmarked across 36 synthetic extensions (10 well-scoped, 12 over-privileged, 14 evasive; 43 permission decisions):

| Tool | Precision | Recall | F1 Score | False-Positive Rate |
|---|:---:|:---:|:---:|:---:|
| **PermAudit** | **100.0%** | **100.0%** | **100.0%** | **0.0%** |
| Grep Baseline | 39.1% | 90.0% | 54.5% | 42.4% (87.5% on evasive code) |
| Mozilla `addons-linter` | 100.0% | 0.0% | 0.0% | 0.0% |

- **Median analysis latency:** 1.5–5.5 ms across fixtures
- **Host narrowing agreement:** 3/3 (100.0%)

---

## Project Structure

```text
.
├── extension/                 # Zero-permission MV3 browser extension
│   ├── manifest.json
│   ├── popup.html             # Obsidian-glass popup & full-tab dashboard UI
│   ├── popup.js               # UI controller, worker bridge, filters, exports
│   ├── analyzer.worker.js     # Dedicated Web Worker with 60s timeout
│   ├── engine.js              # Self-contained browser AST & archive engine
│   └── libs/                  # Local Acorn, acorn-walk, and JSZip bundles
├── src/                       # Core Node.js static-analysis modules & CLI
├── data/                      # Documented API-to-permission map
├── fixtures/                  # 11 controlled baseline fixtures (F-01 to F-11)
├── eval/                      # 36-fixture corpus, runner, and metrics reports
├── test/                      # Unit/integration tests + Playwright UI suite
└── scripts/package.mjs        # Builds & self-verifies .zip and .xpi packages
```
