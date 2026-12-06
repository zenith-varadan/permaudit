# PermAudit — WebExtension Security & Permission Prototype

Static-analysis security and permission auditor for WebExtensions.
Parses JavaScript extension sources with Acorn AST analysis to detect permission usage, bloat, undeclared calls, and malicious outbound data exfiltration.

**Version:** 0.1.0  
**Node.js requirement:** ≥ 20.0.0 (tested on 24.21.0)  
**Safety guarantee:** Safe static analysis. Analyzed code is **never executed**, and no network requests are made.

---

## Quick Start & Visual Demo

### 1. Run Interactive Visual Security Demo
Generate an offline HTML security report for a malicious exfiltration fixture (`F-11`):

```sh
npm run demo
```

Generates `audit-report.html` in the root folder. Open it in any browser (`file:///.../audit-report.html`) to see:
- 🚨 **Critical Alert:** Sensitive data read + outbound network call correlation.
- **Permission Breakdown:** Supported, Potentially Unused, and Undeclared permissions.
- **Evidence Table:** Exact source files, line numbers, columns, and confidence levels.

To generate a clean report for a normal extension:
```sh
npm run demo:clean
```

---

## Running Analysis via CLI

Analyze any fixture or extension folder directly:

```sh
# Terminal JSON + summary output
node src/cli.js fixtures/F-01-direct

# Terminal output + visual HTML report
node src/cli.js fixtures/F-11-exfiltration --html

# Analyze the real demo extension
node src/cli.js ex-extension --html
```

---

## Running the Browser Extension UI

PermAudit includes a self-contained browser extension in `extension/` with zero external network access:

1. Open Firefox Developer Edition or standard Firefox.
2. Navigate to `about:debugging#/runtime/this-firefox`.
3. Click **"Load Temporary Add-on..."** and select `extension/manifest.json`.
4. Click the PermAudit icon in the toolbar.
5. Features inside the extension:
   - **Presets Tab:** Instant one-click audits on 6 security scenarios (including cookie exfiltration).
   - **Local Folder Tab:** Click **"Open in Full Tab"**, then click **"Select Extension Folder"** (or select individual `.js` files) to audit any extension on your machine live.
   - **Custom Code Tab:** Type or paste raw manifest permissions and JavaScript code to test specific patterns on the fly.

---

## Running Automated Tests

```sh
# Run unit test suite (48 tests covering parser, aliases, exfiltration, permissions)
npm test

# Run Playwright browser UI end-to-end tests
npm run test:ui
```

---

## Real Problems Solved by PermAudit

1. **Malicious Data Exfiltration (Session & Cookie Theft):**
   Detects when sensitive API reads (`browser.cookies.*`, `browser.history.*`, `browser.storage.*`) co-occur with outbound network sinks (`fetch(...)`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`) in the same script.
2. **Permission Bloat & Least-Privilege Optimization:**
   Flags permissions declared in `manifest.json` that are never referenced in source code (`potentially-unused`).
3. **Undeclared API Access:**
   Detects restricted API calls made in code that were omitted from `manifest.json`.
4. **Tricky JavaScript Code Patterns:**
   Statically resolves namespace aliases (`const b = browser; b.history.search()`), object destructuring (`const { cookies } = browser`), and constant computed properties (`browser["history"].search()`).
5. **Anti-Obfuscation Safeguards:**
   Flags unresolved dynamic access (e.g. `browser[ns][method]()`) as `uncertain` instead of granting a false clean bill of health.

---

## Project Structure

```
./
├── package.json
├── README.md
├── audit-report.html              Generated visual report
├── LEAN_PROTOTYPE_SPEC.md         Exfiltration detection specification
├── PermAudit_Prototype_PRD_v0.2.md Core prototype PRD
├── src/
│   ├── cli.js                     CLI entry point (JSON + text + HTML generator)
│   ├── analyze-fixture.js         Pipeline orchestrator
│   ├── parse-source.js            Acorn AST parser (zero execution)
│   ├── resolve-limited-aliases.js Alias & destructuring pre-pass
│   ├── extract-api-usage.js       AST walker → raw API detections
│   ├── detect-exfiltration.js     Source & network sink correlation
│   ├── permission-map.js          Documented API-to-permission mapping
│   ├── classify-findings.js       Permission finding label classifier
│   ├── report-json.js             Deterministic JSON report builder
│   └── generate-html-report.js    Standalone visual HTML report generator
├── extension/                     Browser extension UI
│   ├── manifest.json              MV3 extension manifest
│   ├── popup.html                 Full-featured auditor popup & tab view
│   ├── popup.js                   UI event handling, presets, and folder scanner
│   ├── engine.js                  Self-contained browser-side AST auditor
│   └── icons/                     Extension branding icons
├── ex-extension/                  Demo test extension (TabMark)
├── data/
│   └── api-permission-map.json    Documented permission rules
├── fixtures/                      Test fixtures (F-01 through F-11)
├── test/
│   ├── parser.test.js
│   ├── api-extraction.test.js
│   ├── permission-mapping.test.js
│   ├── uncertainty.test.js
│   ├── exfiltration.test.js
│   ├── html-report.test.js
│   ├── fixture-suite.test.js
│   └── playwright-test.mjs        End-to-end browser UI test suite
└── docs/
    ├── limitations.md
    └── prototype-results.md
```

---

## Handover Notes for Main Project

When moving this code into the main project:

1. **Firefox Popup Viewport Sizing:**
   - In Firefox extension popups, keep `width: 520px; min-width: 520px;` on root `html`/`body`.
   - Never set relative `%` or `100vw` on root in popup mode, or Firefox will collapse the popup into a 30px sliver.
   - Use `%` and `vw` units strictly inside `@media screen and (min-width: 42rem)` for full-tab mode.
2. **OS File Dialog Auto-Dismiss:**
   - In Firefox, opening an OS file picker directly from a compact popup causes the popup to blur and close automatically.
   - Always recommend using **"Open in Full Tab"** (`chrome.tabs.create({ url: 'popup.html' })`) when doing local file or folder audits.
3. **Built-in WebExtension APIs:**
   - Keep `browser.runtime` and `chrome.runtime` mapped with `requiredPermission: null` so standard lifecycle methods (`runtime.onInstalled`, `runtime.sendMessage`) do not trigger false "unmapped API" warnings.
4. **Next Implementation Step (Main PRD FR-1 & FR-2):**
   - Add `JSZip` to unpack `.xpi` and `.zip` files in memory.
   - This will allow users to drag-and-drop downloaded store extensions directly into the tool without extracting them manually.

---

## Security Model

- **No Code Execution:** Source code is read strictly as text and parsed into an AST. No `eval`, `Function`, `vm.runInNewContext`, or dynamic `import()` is ever called on target code.
- **No Network Requests:** The analyzer makes zero network calls and works 100% offline.
- **Deterministic:** Same input produces byte-for-byte identical audit reports.
