# PermAudit — Requirements Specification
**Document ID:** DOC-02-REQUIREMENTS  
**Project:** PermAudit (WebExtension Permission & Security Auditor)  
**Author:** Varadan  
**Date:** October – November 2026  
**Status:** Approved / Baseline (Phase 4 — Submission & Seminar)

---

## 1. Functional Requirements

### 1.1 Package Import & Unpacking
- **FR-01 (P0):** Support importing `.xpi` and `.zip` WebExtension archives via drag-and-drop and standard file picker.
- **FR-02 (P0):** Perform in-memory unzipping using JSZip. Validate presence and schema of `manifest.json`.
- **FR-03 (P0):** Enforce strict safety limits: max 20,000 files, max 100 MB total uncompressed, max 10 MB per individual JS file, and 60-second execution timeout.
- **FR-04 (P0):** Pure static analysis: never execute, evaluate (`eval()`), or run untrusted extension code.

### 1.2 Manifest & Entry-Point Parsing
- **FR-05 (P0):** Parse Manifest V2 and Manifest V3 structures, including `permissions`, `optional_permissions`, and `host_permissions`.
- **FR-06 (P0):** Disambiguate API permissions from URL match patterns (e.g., separating `cookies` from `<all_urls>` or `*://*.google.com/*`).
- **FR-07 (P0):** Automatically discover all executable entry points:
  - Background scripts (`background.scripts`, `background.page`, `background.service_worker`).
  - Content scripts (`content_scripts[].js`).
  - Action/popup HTML pages and their referenced `<script src>` tags.
- **FR-08 (P1):** Track static imports and dynamically referenced files (`importScripts`, `new Worker(...)`, `import()`).

### 1.3 JavaScript AST Analysis & Scope Resolution
- **FR-09 (P0):** Parse JavaScript with Acorn parser (`ecmaVersion: "latest"`, `locations: true`). Try `sourceType: "module"`, fallback to `"script"`.
- **FR-10 (P0):** Traverse AST to detect direct WebExtension API calls rooted at `browser`, `chrome`, `window.browser`, or `globalThis.browser`.
- **FR-11 (P1):** Resolve same-file scope aliases, object destructuring (`const { cookies } = browser`), and constant computed properties (`browser["cookies"]`).
- **FR-12 (P1):** Flag unresolved dynamic member accesses (`browser[ns][method]()`) as **Uncertain** instead of granting false clean status.

### 1.4 Permission & Security Finding Engine
- **FR-13 (P0):** Maintain an authoritative, versioned API-to-permission mapping (`data/permission-map.json`) cross-referenced with Mozilla source schemas and MDN.
- **FR-14 (P0):** Flag **UNUSED_PERMISSION**: permission declared in manifest with zero evidence in analyzed code.
- **FR-15 (P0):** Flag **UNDECLARED_PERMISSION**: restricted API call detected in code without corresponding manifest declaration.
- **FR-16 (P1):** Implement contextual permission rules:
  - `tabs`: Require property access (`tab.url`, `tab.title`, `tab.favIconUrl`) or active URL filtering; safe query calls do not trigger warnings.
  - `webRequestBlocking`: Require presence of `"blocking"` flag in listener registration.
  - `clipboardRead` / `clipboardWrite`: Evidence from `navigator.clipboard.*` or `document.execCommand`.
- **FR-17 (P1):** Flag **BROAD_HOST**: suggest narrowing broad host patterns (`<all_urls>`, `*://*/*`) to observed URL domains when network calls are statically resolved.
- **FR-18 (P1):** Flag **POTENTIAL_EXFILTRATION_RISK**: detect co-occurrence of sensitive data sources (`cookies.getAll`, `history.search`) and outbound network sinks (`fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`) in the same script.

### 1.5 UI, Export & Evidence Presentation
- **FR-19 (P0):** Provide a responsive browser interface displaying summary metrics, finding cards, and source evidence.
- **FR-20 (P0):** Display exact file, line number, column, and code snippet for every finding.
- **FR-21 (P0):** Export deterministic JSON reports for automated pipelines and verification.
- **FR-22 (P1):** Export self-contained, offline HTML audit reports with zero external CDN dependencies and full XSS sanitization.

---

## 2. Non-Functional Requirements (NFR)

| ID | Category | Requirement Description | Target / Measurement |
|:---:|---|---|---|
| **NFR-01** | **Performance** | Analyze typical extensions (<= 5 MB unpacked) rapidly. | < 5.0 seconds execution time on standard dev hardware. |
| **NFR-02** | **Privacy & Offline** | 100% offline. Zero external network requests, zero telemetry, no third-party CDNs. | Network tab inspection confirms 0 HTTP/WS requests. |
| **NFR-03** | **Zero Permissions** | PermAudit itself requests **no API and no host permissions** in its own manifest. | `manifest.json` contains empty `permissions` and `host_permissions`. |
| **NFR-04** | **Security / CSP** | Enforce strict Manifest V3 Content Security Policy (no `unsafe-eval`, no inline scripts). | Analysis runs in an isolated worker; code is treated strictly as text. |
| **NFR-05** | **Safety / Limits** | Resist archive exhaustion (zip-bombs, recursive archives, oversized files). | Enforces 100MB unpack limit, 10MB file limit, 60s timeout. |
| **NFR-06** | **Determinism** | Identical extension inputs produce identical JSON finding outputs. | Automated determinism test passes across repeated runs. |
| **NFR-07** | **Usability** | Plain-language explanations; dark/light theme support; keyboard navigation. | WCAG 2.1 AA compliant contrast and button touch targets (>= 44px). |
| **NFR-08** | **Maintainability** | Core analyzer has zero DOM dependency to run identically in CLI and WebExtension. | Unit test runner executes without browser DOM mock. |

---

## 3. Success Metrics Table

| Metric | Target Goal | Validation Corpus | Rationale |
|---|:---:|:---:|---|
| **Unused Permission Precision** | $\ge 90\%$ | Corpus Groups A & B | Avoid false accusations of unused permissions against developers. |
| **Unused Permission Recall** | $\ge 90\%$ | Corpus Groups A & B | Ensure genuine over-privilege is reliably surfaced. |
| **Evasive Pattern Recall** | Superior to `web-ext lint` | Corpus Group C (Aliases/Destructuring) | Core academic differentiator over naive linting and grep. |
| **False-Positive Rate (FPR)** | $\le 10\%$ | Corpus Group A (Well-scoped) | Prevent alert fatigue on properly configured extensions. |
| **Analysis Latency** | $< 5.0\text{ s}$ (Median) | Standard packages ($\le 5\text{ MB}$) | Maintain instant interactivity during developer audit workflows. |
| **Memory Footprint** | $< 150\text{ MB}$ RAM | Peak worker memory during scan | Ensure smooth operation within typical browser tab constraints. |

---

## 4. Non-Goals (Scope Boundaries)

To ensure academic and engineering rigor, the following capabilities are explicitly non-goals:
1. **Not a Malware Sandbox:** PermAudit does not execute code or observe runtime behavior; it models static capability, not intent.
2. **No Full Inter-Procedural Taint Tracking:** Does not perform whole-program control-flow graph (CFG) taint analysis (which is the domain of heavyweight research tools like DoubleX).
3. **No Automatic Runtime Code Decryption:** Cannot inspect code dynamically fetched via `eval()`, remote scripts, or complex multi-stage obfuscators.
4. **No Direct Scanning of Installed Add-ons:** Firefox prevents extensions from reading other extensions' private install directories. Users must import `.xpi` or source archives.
5. **No Chrome-Specific CRX Support:** Designed natively for Firefox Manifest V3 and WebExtensions API ecosystem.
