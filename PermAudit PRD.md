# PermAudit — Product Requirements Document

*Firefox extension for evidence-based least-privilege auditing of WebExtension packages. Major project, 3-week build. Version 1.0, 26 Oct 2026. Author: Varadan.*

## 1. Summary

**PermAudit** is a Firefox extension (WebExtensions API, Manifest V3) that lets a user import another extension's `.xpi` package and check whether its declared permissions are justified by what its code actually does. It parses the manifest and every reachable JavaScript file with the Acorn parser, resolves aliased and obfuscated API calls, and produces evidence-based findings (file, line, code snippet, confidence level) plus an exportable audit report.

The tool never runs the analyzed code. Everything happens locally inside the extension page. PermAudit itself requests **no permissions**.

## 2. Problem and target users

**Problem.** Extensions are installed once and trusted with broad access. Existing tools mostly rate the *declared* permission list. They do not prove whether the code needs, uses or could shrink those permissions. Over-broad host access (for example `<all_urls>`), unused permissions and hidden data paths are hard to demonstrate with evidence.

**Target users.**

- Student and junior extension developers who want to apply least privilege before submitting to addons.mozilla.org (AMO).
- Security reviewers and IT admins in small organizations who approve an extension allowlist and need a defensible, evidence-backed justification.
- Security students learning extension internals.

## 3. Goals and non-goals

### Goals

1. Detect declared-but-unused API permissions, with evidence and confidence.
2. Detect used-but-undeclared API permissions.
3. Suggest narrower host permissions based on URL evidence in the code.
4. Resolve aliased, destructured, constant-folded and bundled/minified API access (the main technical contribution).
5. Produce reproducible reports (JSON + standalone HTML).
6. Be measurable: precision, recall, false-positive rate and analysis time on a labelled corpus, compared with a baseline.
7. (Stretch) Report simple sensitive-source to network-sink paths with evidence.

### Non-goals (state these in the defense)

- Not a malware detector and not a vulnerability scanner. It does not claim an extension is safe or malicious.
- No dynamic or runtime analysis. Code is never executed.
- Cannot read the code of other extensions that are already installed in the browser (Firefox does not expose it). The user imports an `.xpi` file manually.
- No remote services, no cloud, no AI/LLM, no paid APIs, no telemetry.
- Chrome-only `.crx` files are out of scope.
- No full inter-procedural taint analysis. DoubleX is the heavyweight research tool for data-flow vulnerabilities; PermAudit only does lightweight flows (stretch).

## 4. Novelty claim and comparable work

**Hypothesis (not proven unique):** no free tool combines (a) code-evidence verification of permissions, (b) alias/obfuscation-resilient resolution, (c) host-pattern narrowing from URL evidence, and (d) a labelled evaluation against a baseline, as a Firefox-native extension.

| Existing work | What it does | Gap relative to PermAudit |
| --- | --- | --- |
| Extension Auditor (browser extension) | Rates permissions, host access, content script behavior and manifest settings with Critical to Low levels | Rates risk from declarations and settings; does not verify permissions against code usage (to verify against its current feature set) |
| permission-auditor (Rust crate) | Scores a list of permission tokens against a risk database | Operates on the permission list, not on code |
| Mozilla `addons-linter` / `web-ext lint` | Validates extensions against Mozilla rules; third-party docs show an unused-permission message | **Must be tested first** (see section 14). Used as the evaluation baseline |
| 2014 Chrome extension study (arXiv 1403.3235) | One-off measurement: matched manifest permissions to background-script usage; found almost half over-asked | Study, not a reusable tool; background scripts only; Chrome |
| Barth et al., NDSS 2010 | Found most of 25 Firefox extensions needed less than full privilege | Motivating research; legacy extension model |
| DoubleX (CCS 2021) | Static detection of vulnerable data flows from external actors to sensitive APIs | Different goal (vulnerabilities, Chrome); cited for the stretch flow feature |

**Statement for the abstract:** *Unlike Extension Auditor, PermAudit verifies permissions against code evidence and suggests a smaller permission set.*

## 5. Users, scenarios and success

**Scenario A (developer).** Priya has a draft extension requesting `tabs`, `cookies`, `history` and `<all_urls>`. She imports her `.xpi`. PermAudit reports `history` unused (high confidence), `tabs` only needed for `tab.url` reads in one file (medium), and `<all_urls>` narrowable to two domains seen in `fetch` calls (medium). She removes two permissions before submitting.

**Scenario B (reviewer).** An IT admin imports a vendor-supplied extension. The report shows `webRequest` with blocking listeners, `cookies` plus broad hosts, and a source-to-sink path from `cookies.getAll` to `fetch` (if the stretch feature is built). The admin asks the vendor to justify them.

**Product success** (measured, see section 11): high recall and precision on seeded over-privilege, a documented recall figure on evasive cases, low false-positive rate and fast analysis. Targets are goals, not guaranteed results.

## 6. Scope and phases

| Priority | Meaning | Contents |
| --- | --- | --- |
| **P0 (MVP, end of week 1-2)** | Must ship | Import, manifest parsing, API usage extraction, unused/undeclared permission findings, evidence view, JSON export |
| **P1 (week 2-3)** | Core contribution | Alias/obfuscation resolution, host narrowing, confidence engine, HTML report, evaluation harness and results |
| **P2 (stretch)** | Only if ahead | Source-to-sink flows, dangerous-combination rules, history of past audits (IndexedDB) |

## 7. Functional requirements

### 7.1 Import and unpacking

- **FR-1 (P0)** Import a `.xpi` or `.zip` through a file picker and drag-and-drop.
- **FR-2 (P0)** Unzip in memory (JSZip). Reject if `manifest.json` is missing or invalid, with a clear message.
- **FR-3 (P0)** Enforce resource limits to survive hostile input: max 20,000 entries, max 100 MB total uncompressed, max 10 MB per JS file, 60 s analysis timeout in a worker. Exceeding a limit stops analysis and reports why (zip-bomb defense).
- **FR-4 (P0)** Never execute, evaluate or render package code. Treat every string as untrusted (see section 10).

### 7.2 Manifest analysis

- **FR-5 (P0)** Parse `manifest_version` (2 or 3), `permissions`, `optional_permissions`, `host_permissions` (MV3), host patterns inside MV2 `permissions`, `content_scripts[].matches`, and `web_accessible_resources` match patterns.
- **FR-6 (P0)** Separate API permissions from host match patterns correctly (for example `<all_urls>`, `*://*/*`, `https://*.example.com/*`).
- **FR-7 (P0)** Identify entry points: `background.scripts` (and `background.page`), `content_scripts[].js`, HTML pages referenced by `action`/`browser_action`/`page_action`/`sidebar_action`/`options_ui`/`devtools_page`/`chrome_url_overrides`, and `<script src>` tags in those pages (parsed with `DOMParser`, which does not execute scripts).
- **FR-8 (P1)** Follow dynamic loads where the target is a string literal: `importScripts`, `import()`, `new Worker(...)`, `tabs.executeScript({file})`, `scripting.executeScript({files})`. Unreferenced JS files are analyzed but their findings get lower confidence.

### 7.3 JavaScript analysis

- **FR-9 (P0)** Parse each file with Acorn (`ecmaVersion: "latest"`, `locations: true`, `allowHashBang: true`); try `sourceType: "module"` and fall back to `"script"`. Traverse with acorn-walk.
- **FR-10 (P0)** Extract API usage: member chains rooted at `browser`, `chrome`, `window.browser`, `self.browser`, `globalThis.browser` (and `chrome` equivalents), for example `browser.cookies.getAll`.
- **FR-11 (P1)** Alias and constant resolution within a file (own lightweight scope tracker):
  - `const b = browser; b.tabs.query(...)`
  - `const { cookies } = browser;` and `const { getAll } = browser.cookies;`
  - `const api = typeof browser !== "undefined" ? browser : chrome;`
  - computed access with foldable constants: `browser["co" + "okies"]`, `browser[ns].get` where `ns` is a single-assignment constant
  - optional chaining and `Reflect.get` with literals
  - bundled/minified output (esbuild/terser style single-letter aliases)
- **FR-12 (P1)** Anything not resolvable statically (fully dynamic property names, `eval`-like constructs, runtime-fetched code) is recorded as an **unresolved access** and lowers confidence for permissions it could affect. It is never silently ignored.
- **FR-13 (P0)** Files that fail to parse are listed with the error; findings that depend on them get Low confidence.

### 7.4 Permission findings

- **FR-14 (P0)** Maintain a permission map (`data/permission-map.json`): API namespace/method to required permission(s). Primary source: the API schema files shipped in Firefox's source (they declare required permissions per namespace and function); cross-check each entry against MDN. The map is versioned and unit-tested.
- **FR-15 (P0)** Finding type **UNUSED\_PERMISSION**: declared API permission with no usage evidence. Report which files and aliases were searched.
- **FR-16 (P0)** Finding type **UNDECLARED\_PERMISSION**: API used with required permission neither in `permissions` nor `optional_permissions`.
- **FR-17 (P1)** Permissions needing property-level or contextual evidence get special rules and capped confidence:
  - `tabs`: needed to read `url`, `title`, `favIconUrl` on Tab objects or to filter `tabs.query` by `url`/`title`. Most other `tabs.*` calls do not need it.
  - `activeTab`: usage evidence is `tabs.executeScript`/`insertCSS`, `scripting.*`, `tabs.captureVisibleTab` after a user action.
  - `webRequestBlocking`: evidence is a `"blocking"` entry in a `webRequest` listener's extra info.
  - `clipboardRead` / `clipboardWrite`: evidence from `navigator.clipboard.*` and `document.execCommand("copy"|"cut"|"paste")`.
  - `geolocation`: `navigator.geolocation`.
  - `unlimitedStorage` and `background`: indeterminate by static analysis; report as **INFO**, never as unused.
  - `storage`: `browser.storage.*`; `storage.managed` noted separately.
- **FR-18 (P1)** Finding type **DANGEROUS\_COMBINATION** (informational rules): for example `cookies` + broad host access + network sink; `webRequest` + `webRequestBlocking` + broad hosts; `history` + broad hosts + network sink. These describe capability, not intent.

### 7.5 Host-permission analysis

- **FR-19 (P1)** Collect host evidence from: `fetch`, `XMLHttpRequest.open`, `WebSocket`, `EventSource`, `navigator.sendBeacon`, `new URL(...)`, `webRequest` filter `urls`, `cookies` `url`/`domain` options, `tabs.create/update` targets and `scripting` / `executeScript` targets. Static string prefixes of template literals and constant concatenation are evaluated.
- **FR-20 (P1)** Finding type **BROAD\_HOST**: a declared pattern (for example `<all_urls>`, `*://*/*`) where all evidence fits a smaller set. Output the suggested minimal pattern list **only if** there are no unresolved dynamic URL sinks; otherwise report "cannot narrow" with the reason.
- **FR-21 (P1)** Content script `matches` broader than the hostnames the script checks or references: report with Low-Medium confidence.

### 7.6 Confidence engine

- **FR-22 (P0/P1)** Each finding has a confidence of **High**, **Medium** or **Low**:
  - **High:** direct, literal API access in a parsed, manifest-reachable file; for UNUSED, all reachable files parsed and no unresolved access that could cover the API.
  - **Medium:** evidence required alias/constant resolution, or the rule is contextual (for example `tabs`, `activeTab`), or some files are unreachable-only.
  - **Low:** unresolved dynamic access exists, a file failed to parse, code appears to be runtime-loaded, or the package is heavily obfuscated.
- **FR-23 (P1)** Each finding carries an **evidence trail**: the steps taken (for example `b -> browser`, `b.cookies.getAll` at `bg.js:42`).

### 7.7 UI and reporting

- **FR-24 (P0)** Toolbar button opens a full-tab extension page (`app/index.html`).
- **FR-25 (P0)** Screens: **Import**; **Summary** (counts by type/confidence; table of declared permissions vs evidenced permissions); **Findings** (filter by type/confidence; detail panel with code snippet and line highlight, shown as text only); **Host access**; **Export**.
- **FR-26 (P0)** Export a JSON report (schema in section 9) via `Blob` + download link.
- **FR-27 (P1)** Export a standalone HTML report (no external resources, all values escaped).
- **FR-28 (P1)** Show analysis time, file counts and parse failures in the report footer for reproducibility.
- **FR-29 (P2)** Compare two audits (for example version 1 vs version 2 of the same extension).

### 7.8 Stretch: source-to-sink paths (P2)

- **FR-30** Sources: `cookies.get/getAll`, `history.search/getVisits`, `tabs.query` results' `url`/`title`, `bookmarks.*`, `storage.local.get` of sensitive keys (heuristic), form-field reads in content scripts.
- **FR-31** Sinks: `fetch`, `XMLHttpRequest.send`, `navigator.sendBeacon`, `WebSocket.send`, `Image().src` and `runtime.sendMessage` forwarding.
- **FR-32** Intra-file and simple message-passing flows only (assignments, call arguments, simple callbacks and `await`). Output the path with file:line steps and cap at Medium confidence. Document that this is lightweight and not a replacement for DoubleX.

## 8. Non-functional requirements

| ID | Requirement |
| --- | --- |
| NFR-1 Performance | Analyze a typical extension (<= 5 MB unpacked) in under 5 s on the developer laptop; report median and p95 over the corpus |
| NFR-2 Privacy | Fully offline. No network requests, no telemetry, no remote fonts or scripts. The imported file never leaves the machine |
| NFR-3 Permissions | PermAudit's own manifest requests **no API permissions and no host permissions** in the MVP (demo talking point: the auditor passes its own audit) |
| NFR-4 Security | Strict extension CSP (no `unsafe-eval`, no remote code); analysis runs in a Web Worker; see section 10 |
| NFR-5 Reproducibility | Same input produces the same report (deterministic ordering); tool version and permission-map version recorded in the report |
| NFR-6 Maintainability | Modular core with no DOM dependency so it can run under Node for tests and the evaluation harness |
| NFR-7 Usability | Plain-language explanation for every finding; keyboard-navigable; readable contrast; light/dark respects system setting |
| NFR-8 Compatibility | Desktop Firefox. Set `strict_min_version` to the oldest version actually tested |

## 9. Architecture and data

### 9.1 Platform decisions

- **Manifest V3** for PermAudit itself, with `action`, an event-page background script (`background.scripts`; Firefox does not use service workers for extension backgrounds) that only opens the app tab, and `browser_specific_settings.gecko.id` set. The analyzed packages can be MV2 or MV3.
- **Main UI is an extension page**, not a popup (popups are too small for reports).
- **File import** with `<input type="file">` and the Drag and Drop API. **Export** with `Blob` and an anchor `download` attribute (no `downloads` permission needed).
- **Analysis in a dedicated Web Worker** so the UI stays responsive and a timeout can terminate it.
- **Bundling** with esbuild (output single files for page, worker and background). Acorn, acorn-walk and JSZip are open-source npm packages.
- Verify on day 1: worker creation from an extension page under the MV3 CSP, `DOMParser` use, and download via `Blob`. These are expected to work but confirm early.

### 9.2 Pipeline

`File -> unpack (limits) -> manifest parse -> entry-point discovery -> per-file parse (Acorn) -> scope/alias resolution -> API usage + host evidence extraction -> rule engine (permission map) -> confidence scoring -> findings -> UI / JSON / HTML`

### 9.3 Finding schema (JSON)

```json
{
  "tool": { "name": "PermAudit", "version": "1.0.0", "permissionMapVersion": "2026-10" },
  "package": { "name": "example.xpi", "sha256": "...", "manifestVersion": 3, "sizeBytes": 123456 },
  "declared": { "permissions": ["tabs", "cookies"], "optional": [], "hosts": ["<all_urls>"] },
  "findings": [
    {
      "id": "F-001",
      "type": "UNUSED_PERMISSION",
      "permission": "history",
      "confidence": "High",
      "explanation": "No call to browser.history.* found in 7 parsed files.",
      "evidence": [],
      "searched": { "files": 7, "unresolvedAccesses": 0, "parseFailures": 0 }
    },
    {
      "id": "F-002",
      "type": "BROAD_HOST",
      "declared": "<all_urls>",
      "suggested": ["https://api.example.com/*"],
      "confidence": "Medium",
      "evidence": [{ "file": "bg.js", "line": 42, "snippet": "fetch(`https://api.example.com/v1/${id}`)", "trail": ["template prefix resolved"] }]
    }
  ],
  "stats": { "filesAnalyzed": 7, "analysisMs": 380 }
}
```

### 9.4 Permission map (excerpt, to be validated in week 1)

| API / evidence | Permission | Note |
| --- | --- | --- |
| `browser.alarms.*` | `alarms` |  |
| `browser.bookmarks.*` | `bookmarks` |  |
| `browser.browsingData.*` | `browsingData` |  |
| `browser.cookies.*` | `cookies` | also needs host permission for the target cookies |
| `browser.downloads.*` | `downloads` | `downloads.open` needs `downloads.open` |
| `browser.history.*` | `history` |  |
| `browser.management.*` | `management` | `getSelf` and `uninstallSelf` do not need it (verify) |
| `browser.menus.*` / `contextMenus.*` | `menus` or `contextMenus` | check which Firefox accepts |
| `browser.notifications.*` | `notifications` |  |
| `browser.runtime.connectNative` / `sendNativeMessage` | `nativeMessaging` |  |
| `browser.privacy.*`, `proxy.*`, `dns.*`, `identity.*`, `sessions.*`, `search.*`, `topSites.*`, `find.*`, `idle.*`, `theme.*` | same-named permission |  |
| `browser.scripting.*` | `scripting` | plus host permission or `activeTab` |
| `browser.storage.*` | `storage` |  |
| `browser.tabs.hide/show` | `tabHide` |  |
| `browser.tabs.*` (properties `url`, `title`, `favIconUrl`) | `tabs` | contextual rule FR-17 |
| `browser.webNavigation.*` | `webNavigation` |  |
| `browser.webRequest.*` | `webRequest` | blocking needs `webRequestBlocking`; `filterResponseData` needs `webRequestFilterResponse` |
| `browser.declarativeNetRequest.*` | `declarativeNetRequest` (or `...WithHostAccess`) |  |
| `navigator.clipboard.*`, `execCommand` | `clipboardRead` / `clipboardWrite` | contextual |
| `navigator.geolocation` | `geolocation` |  |

Namespaces that need no permission (for example `windows`, most of `runtime`, `i18n`, `extension`, `commands`, `permissions`, `action`) must be in an explicit allowlist so they are never flagged.

## 10. Security and threat model for PermAudit itself

The tool processes **untrusted packages**, so it must be hardened:

| Threat | Mitigation |
| --- | --- |
| Zip bomb or huge archive exhausts memory | Entry/size limits (FR-3), worker with timeout |
| Malicious code in package executes inside the tool | Never `eval`, never inject package scripts or HTML into a live document; `DOMParser` only; strict CSP |
| XSS through file names, snippets or manifest strings in the report | Render with `textContent`; HTML export escapes all values; no inline event handlers |
| Path traversal in file names | Files stay in memory; names are display-only |
| Parser denial of service (pathological JS) | Per-file size cap and worker timeout; failure recorded as a finding |
| Data leakage | No network access, no remote resources, no permissions |
| Misleading results | Confidence levels, unresolved-access counts, documented limitations |

Ethics and lab use: analyze only your own extensions, open-source extensions and the synthetic corpus. Test fixtures that mimic risky behavior must be harmless (no real exfiltration endpoints; use `localhost` or reserved example domains).

## 11. Evaluation plan

### 11.1 Corpus (build it as you develop, week 1-3)

Target about 36 labelled extensions, each with a `ground-truth.json` stating the truly used permissions, intended findings and hosts:

| Group | Count | Purpose |
| --- | --- | --- |
| A: well-scoped | 10 | Correct permissions; any finding is a false positive |
| B: seeded over-privilege | 12 | Unused permissions, broad hosts, missing declarations |
| C: evasive | 14 | Aliases, destructuring, computed constants, minified/bundled code, dynamic loads, optional chaining |
| D: real-world (optional) | 20 | Open-source AMO extensions; manually verify a sample of findings |

Groups A-C are written by you (templates + a generator script). Group D has no perfect ground truth, so report it as a manually verified sample, not as accuracy.

### 11.2 Metrics

Unit of evaluation: one (extension, declared permission) decision, labelled *used* or *unused*; plus one (extension, host pattern) decision for narrowing.

- Precision, recall and F1 for UNUSED\_PERMISSION, per group.
- False-positive rate (flagging a used permission as unused).
- Agreement with the host-narrowing ground truth.
- Confidence calibration: share of High-confidence findings that are correct.
- Analysis time: median and p95 per extension and per MB.

### 11.3 Baseline and comparison

- **Baseline 1:** `web-ext lint` (addons-linter) on the same packages. Record exactly which of its messages count as unused/missing-permission findings.
- **Baseline 2:** a naive substring search (`grep` for `browser.<ns>`) to quantify what AST + alias resolution adds.
- Report results per group so that the value of alias resolution shows up in group C.

### 11.4 Targets (goals, not promises)

- Groups A+B: precision and recall >= 90%; false-positive rate <= 10%.
- Group C: higher recall than both baselines; report the exact number honestly even if below 90%.
- Typical package analyzed in < 5 s.

## 12. Milestones (3 weeks)

Week numbering assumes starting right after abstract approval. Each milestone has a definition of done.

### Week 1 — Foundation and MVP engine

| Day | Work | Done when |
| --- | --- | --- |
| 1 | Toolchain (Node LTS, esbuild, web-ext), repo, MV3 skeleton opens the app tab. **Feasibility checks** (section 14). Run `web-ext lint` baseline test | Extension loads via `about:debugging`; lint test result recorded |
| 2 | Import UI, JSZip unpack with limits, manifest parser (FR-1 to FR-7) | Imports sample `.xpi` and prints parsed manifest |
| 3 | Entry points, Acorn parse, direct API usage extraction (FR-9, FR-10) | Lists API calls per file with line numbers |
| 4 | Permission map v1 (from Firefox schemas + MDN), UNUSED/UNDECLARED findings (FR-14 to FR-16) | Unit tests pass on 10 fixtures |
| 5 | Findings UI with snippets, JSON export (FR-24 to FR-26) | **MVP demo possible** |
| 6-7 | Start corpus groups A and B; write unit tests; buffer | 12+ labelled fixtures |

### Week 2 — Core contribution

| Day | Work | Done when |
| --- | --- | --- |
| 8-9 | Scope tracker: aliases, destructuring, constant folding, computed access (FR-11, FR-12) | Group C basics resolved in tests |
| 10 | Contextual permission rules: `tabs`, `activeTab`, `webRequestBlocking`, clipboard (FR-17) | Rule tests pass |
| 11 | Host evidence + BROAD\_HOST narrowing (FR-19 to FR-21) | Seeded broad-host fixtures flagged with a suggested set |
| 12 | Confidence engine and evidence trails (FR-22, FR-23) | Every finding has a confidence and trail |
| 13-14 | Corpus group C; evaluation script (Node) producing metrics tables; buffer | First full evaluation run |

### Week 3 — Evaluation, polish, defense

| Day | Work | Done when |
| --- | --- | --- |
| 15 | Run baselines (web-ext lint, grep); fix top false positives/negatives | Results table for groups A-C |
| 16 | HTML report export, summary dashboard, host view (FR-27, FR-28) | Standalone report opens offline |
| 17 | Optional: dangerous-combination rules (FR-18) or source-to-sink stretch (FR-30 to FR-32) | Only if all above done |
| 18 | Hardening pass: limits, XSS tests, malformed packages | Security test checklist green |
| 19 | Optional real-world sample (group D); docs: README, limitations, threat model | Docs complete |
| 20-21 | Demo script, rehearse 2-minute defense, signed unlisted build (optional), buffer | Demo runs end to end offline |

**Cut order if time runs short:** FR-29, FR-30 to FR-32, FR-18, group D, then HTML export. Never cut: unpack limits, evidence view, confidence levels, the evaluation.

## 13. Testing plan

- **Unit tests** (Node built-in test runner or Vitest): manifest parsing, host-pattern parsing, permission map, alias resolver cases, confidence rules.
- **Fixture tests:** each corpus extension has expected findings; the evaluation script compares and outputs a metrics table (CSV and Markdown).
- **Robustness tests:** corrupt zip, missing manifest, deeply nested JSON, 10 MB minified file, syntax error file, zip with 25,000 entries, filenames containing HTML.
- **Manual UI test:** import, filter, open evidence, export, re-import the JSON.
- **Self-audit:** run PermAudit on its own `.xpi` and confirm zero permission findings.

## 14. Risks, assumptions and early checks

| Risk / assumption | Impact | Mitigation / check |
| --- | --- | --- |
| `web-ext lint` already finds unused permissions well | Novelty shrinks | **Day 1:** lint a test extension with an unused `cookies`. If it already catches simple cases, focus the claim on evasive cases (alias resolution), host narrowing and evidence/confidence, and say so |
| Permission map errors cause false results | Credibility | Derive from Firefox API schemas, cross-check MDN, unit-test every entry, version the map |
| Alias resolution is harder than planned | Delay | Time-box to 3 days; support the common patterns first; record unresolved accesses instead of guessing |
| Obfuscated or runtime-loaded code defeats analysis | Lower recall | Confidence levels, unresolved-access counts, clear limitations |
| MV3 specifics in Firefox (worker, CSP, download) | Rework | Day-1 feasibility checks; fall back to MV2 manifest only if a blocker appears (the analyzer core stays the same) |
| AMO signing requirements changed (for example gecko id, data-collection declaration for new add-ons) | Cannot publish signed build | Check current AMO docs before signing; temporary loading is enough for the demo |
| Peer duplicates the idea | Rule violation | Claim on the shared sheet now and keep the differentiators (alias resolution, host narrowing, evaluation) in the abstract |
| Scope creep | Missed deadline | Respect the cut order in section 12 |

## 15. Known limitations to state in the defense

1. Static analysis cannot see code fetched or generated at runtime.
2. Heavily obfuscated code reduces recall; findings are therefore graded by confidence.
3. "Unused" can be a false positive when a permission is needed only on a rare code path or through implicit browser behavior.
4. Host narrowing is a suggestion based on observed URLs; it is withheld when URL sinks are dynamic.
5. The labelled corpus is synthetic; results show feasibility, not real-world accuracy.
6. Findings describe capability and over-privilege, not intent.

## 16. Demo script (live, offline)

1. Show PermAudit's own manifest: no permissions.
2. Import a seeded-bad extension (broad hosts, unused `history`, `cookies` through an alias). Show the summary table and findings.
3. Open a finding: code snippet, evidence trail, confidence.
4. Show the host-narrowing suggestion.
5. Show the same obfuscated case where `grep` and `web-ext lint` miss it (use real results from your evaluation).
6. Export JSON/HTML; import the minimal-permission fixed version and show the clean result.
7. Show the metrics table.

## 17. Repository structure

```
permaudit/
├── manifest.json
├── package.json
├── src/
│   ├── background/background.js
│   ├── app/ (index.html, app.js, styles.css, views/)
│   ├── worker/analyzer.worker.js
│   ├── core/
│   │   ├── unpack.js
│   │   ├── manifest-parser.js
│   │   ├── entrypoints.js
│   │   ├── js-parser.js
│   │   ├── scope-resolver.js
│   │   ├── api-usage.js
│   │   ├── host-analyzer.js
│   │   ├── rules.js
│   │   ├── confidence.js
│   │   └── flows.js            (stretch)
│   ├── data/permission-map.json
│   └── report/ (json-export.js, html-export.js)
├── test/ (unit tests, malformed-package tests)
├── eval/
│   ├── corpus/ (A-well-scoped, B-over-privileged, C-evasive, D-real-world)
│   ├── ground-truth/
│   ├── baselines/ (web-ext-lint/, grep/)
│   ├── run-eval.mjs
│   └── results/
├── docs/ (PRD.md, threat-model.md, limitations.md, demo-script.md)
├── scripts/ (build.mjs, package.mjs)
└── README.md
```

## 18. Tooling and dependencies (all free and open source)

Node.js LTS and npm; esbuild; `acorn`, `acorn-walk`, `jszip`; `web-ext` (run, lint, build); Firefox (Developer Edition recommended) for testing; Git and GitHub. No paid services. Test and load the extension through `about:debugging` -> This Firefox -> Load Temporary Add-on.

## 19. What you will learn while building it

WebExtension architecture and the permission model; how Firefox exposes APIs; parsing JavaScript into ASTs; scope analysis and constant folding; designing low-false-positive static rules; defending a tool against hostile input; experiment design (labelled corpus, precision/recall, baselines); packaging and signing for AMO; writing a threat model and honest limitations.

## 20. Resume line (fill in the real numbers after evaluation)

*Built PermAudit, a Firefox extension that audits WebExtension packages with AST-based static analysis; resolves aliased/minified API access and suggests least-privilege host permissions; evaluated on N labelled extensions (precision X%, recall Y%, FPR Z%) versus web-ext lint; the tool itself requests zero permissions.*

## 21. Open decisions

- Exact `strict_min_version` (set to the oldest Firefox you actually test).
- Whether to publish an unlisted signed build.
- Whether the stretch flow feature or the real-world sample gets the remaining time (recommend the real-world sample first because it strengthens the evaluation).
