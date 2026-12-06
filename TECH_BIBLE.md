# PermAudit — Tech Bible & Engineering Reference
**Version:** 1.0.0  
**Project:** PermAudit (WebExtension Permission & Security Auditor)  
**Author:** Varadan  
**Date:** November 2026  
**Status:** Canonical Engineering Reference (Phase 4 — Submission & Seminar)

---

## 1. Project Overview & Core Philosophy

PermAudit is a local-first, zero-permission Firefox WebExtension and CLI tool for static security auditing of browser extension packages (`.xpi` / `.zip`). It verifies whether declared permissions correspond to genuine code usage, flags over-privileged host access, and alerts on malicious data exfiltration channels.

### Core Engineering Principles
1. **Never Execute Untrusted Code:** All analysis is strictly static. Analyzed code is parsed into Abstract Syntax Trees (ASTs) as data; `eval`, `Function`, and script injections are prohibited.
2. **Zero-Permission Self-Audit:** PermAudit's own Manifest V3 declares zero API permissions and zero host permissions. The auditor passes its own audit.
3. **Evidence-Based Findings:** Every finding is linked to an exact file, line, column, and code snippet with confidence levels (High, Medium, Low).
4. **Honest Uncertainty:** When dynamic code patterns (`browser[expr]`) or parse errors occur, PermAudit reports them as **Uncertain** rather than granting a false bill of health.
5. **Completely Offline:** Zero external network calls, zero analytics, zero remote fonts or scripts.

---

## 2. Technology Stack & Dependencies

| Layer | Technology | Version | Purpose |
|---|---|---|---|
| **Runtime Environment** | Node.js | $\ge 20.0.0$ (LTS) | Local testing, CI/CD, and CLI runner. |
| **AST Parser** | `acorn` | `^8.14.1` | ECMAScript parser producing ESTree-compliant ASTs. |
| **AST Traversal** | `acorn-walk` | `^8.3.4` | Fast, lightweight syntax tree walker. |
| **Archive Decompression**| `jszip` | `^3.10.1` | In-memory decompression of `.xpi` / `.zip` packages. |
| **Browser Runtime** | Firefox / Gecko | $\ge 109.0$ | Host platform for Manifest V3 extension. |
| **Test Runner** | Node Test Runner | Built-in (`node:test`) | Unit tests and fixture regression suite. |
| **E2E UI Testing** | Playwright | `^1.40.0` | Browser automation testing for extension popup/tab. |
| **Bundle Tool** | esbuild | `^0.20.0` | Single-file worker and extension bundle compilation. |

---

## 3. Repository Structure & Directory Map

```text
permaudit/
├── manifest.json              # PermAudit's own MV3 manifest (0 permissions)
├── package.json               # Dependencies and test/build scripts
├── TECH_BIBLE.md              # Canonical engineering reference (this file)
├── PermAudit PRD.md           # Product Requirements Document
├── docs/                      # Phase & architecture documentation
│   ├── 01-discovery.md
│   ├── 02-requirements.md
│   ├── 03-prd.md
│   ├── 05-architecture.md
│   ├── 06-schema.md
│   ├── 09-test-strategy.md
│   ├── 10-sprint-plan.md
│   ├── 11-environments-and-access.md
│   ├── limitations.md
│   └── prototype-results.md
├── src/                       # Core analysis engine
│   ├── cli.js                 # Terminal CLI entry point
│   ├── analyze-fixture.js     # Analysis pipeline orchestrator
│   ├── parse-source.js        # Acorn parser wrapper with error capture
│   ├── resolve-limited-aliases.js # Scope & alias pre-pass
│   ├── extract-api-usage.js   # AST walker & API reference extractor
│   ├── detect-exfiltration.js # Sensitive source & network sink correlator
│   ├── permission-map.js      # API-to-permission mapping engine
│   ├── classify-findings.js   # Finding taxonomy classifier & confidence scorer
│   ├── report-json.js         # Deterministic JSON report builder
│   └── generate-html-report.js# Standalone, offline HTML report generator
├── extension/                 # Firefox WebExtension frontend
│   ├── manifest.json          # MV3 manifest
│   ├── popup.html             # Full-featured tab & popup dashboard
│   ├── popup.js               # UI controller & event handlers
│   ├── engine.js              # In-browser AST engine
│   └── libs/                  # Bundled Acorn & Walk libraries for browser
├── data/                      # Rule definitions
│   └── api-permission-map.json# Official WebExtension API permission map
├── fixtures/                  # Labelled test corpus (F-01 to F-11)
└── test/                      # Automated test suite
    ├── parser.test.js
    ├── api-extraction.test.js
    ├── permission-mapping.test.js
    ├── uncertainty.test.js
    ├── exfiltration.test.js
    ├── fixture-suite.test.js
    └── playwright-test.mjs
```

---

## 4. Development Workflow & Commands

### 4.1 Installing Dependencies
```sh
npm install
```

### 4.2 Running the Automated Test Suite
```sh
# Run all unit tests and 11 PRD fixture tests
npm test

# Run browser UI Playwright tests
npm run test:ui
```

### 4.3 Running Analysis via CLI
```sh
# Run analysis on a fixture
node src/cli.js fixtures/F-01-direct

# Generate standalone offline HTML report
node src/cli.js fixtures/F-11-exfiltration --html
```

### 4.4 Loading the Extension in Firefox
1. Open Firefox or Firefox Developer Edition.
2. Navigate to `about:debugging#/runtime/this-firefox`.
3. Click **"Load Temporary Add-on..."**.
4. Select `extension/manifest.json`.
5. PermAudit icon appears in the toolbar. Click to open or click **"Open in Full Tab"**.

---

## 5. Security & Safety Guidelines

1. **Defensive Archive Unpacking:**
   - Always reject files with $> 20,000$ entries.
   - Discard archives that expand beyond $100\text{ MB}$.
   - Stop processing any single script larger than $10\text{ MB}$.
2. **Worker Watchdog:**
   - Terminate the Web Worker if processing exceeds 60 seconds.
3. **HTML Sanitization:**
   - In DOM updates: strictly use `element.textContent` for file paths and snippets.
   - In HTML export: escape `&`, `<`, `>`, `"`, and `'` with standard HTML entities.
4. **Offline Isolation:**
   - No `fetch()`, `XMLHttpRequest`, or `WebSocket` connections are initiated by PermAudit.

---

## 6. Architecture Decision Records (ADR) Log

| ADR ID | Title | Status | Primary Rationale |
|:---:|---|:---:|---|
| **ADR-0001** | Web Worker + Full-Tab Extension UI | Approved | Keeps browser tab responsive during heavy AST parses; avoids popup clipping bugs. |
| **ADR-0002** | Acorn AST Parser | Approved | Pure JS, small footprint (<300KB), runs identically in Node.js and Firefox. |
| **ADR-0003** | In-Memory Ephemeral Unpacking | Approved | Guarantees zero disk residue of analyzed third-party packages. |
| **ADR-0004** | Co-occurrence Exfiltration Heuristic | Approved | Detects sensitive source + sink leakage without heavyweight taint graphs. |
