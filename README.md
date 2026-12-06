# PermAudit — WebExtension Security & Permission Auditor

Offline, zero-permission Manifest V3 extension and Node.js static-analysis auditor for WebExtensions.  
Parses extension manifests, HTML entry points, and JavaScript sources with Acorn AST analysis to verify declared permissions against code evidence, narrow broad host patterns, and flag potential data exfiltration.

**Version:** 1.0.0  
**Node.js requirement:** ≥ 20.0.0  
**Safety guarantee:** 100% static analysis and 100% offline. Analyzed code is **never executed**, PermAudit requests **zero browser permissions**, and zero network requests are made.

---

## Loading the Extension Locally

### Firefox (`about:debugging`)
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **"Load Temporary Add-on..."**.
3. Select `extension/manifest.json`.
4. Click the **PermAudit** toolbar icon for compact popup mode, or click the **Open Tab Mode** button for the full-screen dashboard.

### Brave / Chrome (`Load unpacked`)
1. Open `brave://extensions` or `chrome://extensions` and enable **Developer mode**.
2. Click **"Load unpacked"** and select the `extension/` folder.

---

## Core Capabilities

1. **In-Memory `.xpi` / `.zip` & Local Folder Auditing:**
   - Drag and drop `.xpi` / `.zip` packages or select unpacked extension folders/files directly in the **Local folder** tab.
   - Runs inside a dedicated Web Worker (`extension/analyzer.worker.js`) with a 60-second watchdog timeout and zip-bomb caps (max 20,000 entries, 100 MB uncompressed, 10 MB per JS file).
2. **Permission Verification & Contextual Rules:**
   - Flags `potentially-unused`, `supported-by-detected-usage`, `detected-usage-not-declared`, and `unmapped-api`.
   - Applies contextual rules for `tabs` (reading `url`/`title`/`favIconUrl` or `captureVisibleTab`), `webRequestBlocking` (`'blocking'` flag), `clipboardRead`/`clipboardWrite`, `geolocation`, and `unlimitedStorage`/`background`.
3. **Alias, Destructuring & Bundle Resilience:**
   - Resolves namespace aliases (`const b = browser`), chained aliases (`const c = b`), conditional polyfills (`typeof browser !== 'undefined' ? browser : chrome`), global wrappers (`window.browser`, `globalThis.browser`), destructured namespaces/methods, optional chaining (`browser?.cookies`), and folded string constants (`browser['co' + 'okies']`).
   - Flags dynamic lookups (`browser[ns][method]()`) honestly as `uncertain` instead of granting a false clean pass.
4. **Host Permission Narrowing:**
   - Separates MV2/MV3 API permissions from host patterns (`<all_urls>`, `*://*/*`, `host_permissions`).
   - Suggests minimal domain patterns from static outbound URLs (`fetch`, `XHR`, `WebSocket`, `sendBeacon`, template prefixes) unless dynamic URLs prevent safe narrowing.
5. **Malicious Exfiltration Co-Occurrence Detection:**
   - Flags scripts where sensitive API reads (`cookies`, `history`, `storage`) co-occur with outbound network sinks (`fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`).
6. **Offline Report Exports:**
   - Export deterministic JSON and XSS-escaped standalone HTML reports directly from the UI or CLI.

---

## Commands

```sh
# Install dependencies
npm install

# Run all 64 unit & integration tests
npm test

# Run Playwright browser UI end-to-end tests
npm run test:ui

# Run the 36-fixture evaluation benchmark vs grep and Mozilla addons-linter
npm run eval

# Build distributable packages (dist/permaudit-1.0.0.zip and .xpi)
npm run package

# Analyze a folder or fixture via CLI (add --html to generate audit-report.html)
node src/cli.js fixtures/F-11-exfiltration --html
```

---

## Evaluation Summary (`npm run eval`)

Benchmarked across 36 synthetic extensions (10 well-scoped, 12 over-privileged, 14 evasive; 43 permission decisions):

| Tool | Precision | Recall | F1 Score | False-Positive Rate |
|---|:---:|:---:|:---:|:---:|
| **PermAudit** | **100.0%** | **100.0%** | **100.0%** | **0.0%** |
| Grep Baseline | 39.1% | 90.0% | 54.5% | 42.4% (87.5% on evasive code) |
| Mozilla `addons-linter` | 100.0% | 0.0% | 0.0% | 0.0% |

- **Median analysis latency:** 2.61 ms (p95: 4.06 ms)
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
├── test/                      # 64 unit/integration tests + Playwright UI suite
├── scripts/package.mjs        # Builds & self-verifies .zip and .xpi packages
└── docs/ & TECH_BIBLE.md      # Architecture, schema, test plan, and reports
```
