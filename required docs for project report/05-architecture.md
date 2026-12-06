# PermAudit — System Architecture & Stack Specification
**Document ID:** DOC-05-ARCHITECTURE  
**Project:** PermAudit (Firefox Extension Permission & Security Auditor)  
**Author:** Varadan  
**Date:** November 2026  
**Status:** Approved / Baseline (Phase 4 — Submission & Seminar)

---

## 1. High-Level Architecture Overview

PermAudit is designed as a modular, local-first static analysis system. It is implemented as a Firefox Manifest V3 WebExtension that executes entirely in the user's browser, complemented by a headless Node.js CLI engine that shares the identical core analysis modules.

```
+-------------------------------------------------------------------------+
|                         PermAudit WebExtension                          |
|                                                                         |
|  +--------------------+     PostMessage      +-----------------------+  |
|  |   UI / Dashboard   | <==================> |  Analysis Web Worker  |  |
|  | (Full-Tab App DOM) |                      | (Non-blocking Engine) |  |
|  +--------------------+                      +-----------------------+  |
|           |                                              |              |
|           | User Drop                                    |              |
|           v                                              v              |
|     [.xpi / .zip]                                 +---------------+     |
|                                                   |  Acorn Parser |     |
|                                                   +---------------+     |
|                                                          |              |
|                                                          v              |
|                                                   +---------------+     |
|                                                   |  Rule Engine  |     |
|                                                   +---------------+     |
+-------------------------------------------------------------------------+
```

---

## 2. Core Processing Pipeline

The static analysis pipeline proceeds through eight deterministic stages:

```
[Import .xpi/.zip]
       │
       ▼
1. Safe In-Memory Unpack (JSZip) ──> Enforces size/entry limits (Zip-bomb guard)
       │
       ▼
2. Manifest Parser ───────────────> Extracts declared permissions, hosts, match patterns
       │
       ▼
3. Entry-Point Discovery ─────────> Maps background, content scripts, popup HTML scripts
       │
       ▼
4. JavaScript AST Parser ─────────> Acorn produces ESTree ASTs with line/col positions
       │
       ▼
5. Scope & Alias Resolver ────────> Tracks top-level aliases, destructuring, constant folding
       │
       ▼
6. API & Sink Extractor ──────────> Traverses AST via acorn-walk; extracts calls & network sinks
       │
       ▼
7. Rule & Correlation Engine ─────> Maps APIs to permissions; correlates sources + sinks (exfil)
       │
       ▼
8. Confidence & Output Engine ────> Computes High/Med/Low confidence; emits UI/JSON/HTML
```

---

## 3. Component Breakdown

### 3.1 Unpack & Safety Guard (`src/core/unpack.js`)
- Uses `JSZip` to read archives into memory.
- **Defensive Limits (FR-03):**
  - Reject archives with $> 20,000$ files.
  - Reject archives exceeding $100\text{ MB}$ uncompressed volume.
  - Reject individual JavaScript files exceeding $10\text{ MB}$.
- **Zero Disk Persistence:** Analyzed packages reside exclusively in ephemeral memory buffers.

### 3.2 Manifest & Entry-Point Discovery (`src/core/manifest-parser.js`)
- Normalizes MV2 and MV3 manifests.
- Extracts `permissions`, `optional_permissions`, and `host_permissions`.
- Disambiguates API tokens (`cookies`) from URL patterns (`*://*.example.com/*`).
- Parses HTML entry points using `DOMParser` (which safely inspects markup without executing `<script>` tags).

### 3.3 AST Engine & Alias Resolver (`src/core/js-parser.js`, `scope-resolver.js`)
- Employs **Acorn** with `ecmaVersion: "latest"` and `locations: true`.
- Parses scripts under `sourceType: "module"` with automatic fallback to `"script"`.
- Tracks identifier renames within file scope:
  - `const b = browser; b.history.search()` $\rightarrow$ tracks `b` as `browser`.
  - `const { cookies } = browser;` $\rightarrow$ tracks `cookies` as `browser.cookies`.
  - `browser["history"]` $\rightarrow$ evaluates literal string keys.
- Catches dynamic access expressions (`browser[ns][fn]()`) and logs them as **Unresolved Accesses**.

### 3.4 Permission & Security Correlation Engine (`src/core/rules.js`, `flows.js`)
- **Permission Map:** Authoritative JSON rulebook linking API namespaces and methods to required permissions based on Firefox source schemas (`toolkit/components/extensions/schemas/`).
- **Contextual Heuristics:** Evaluates `tabs` property reads (`tab.url`, `tab.title`) and `webRequest` `"blocking"` flags.
- **Exfiltration Correlator:** Employs co-occurrence heuristics to flag scripts that simultaneously access sensitive sources (`cookies`, `history`, `storage`) and call network sinks (`fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`).

### 3.5 Worker Threading Model (`src/worker/analyzer.worker.js`)
- All parsing and AST traversals execute inside a dedicated **Web Worker**.
- Prevents UI blocking during audits of large multi-file packages.
- Features a hard 60-second watchdog timer: if parsing hangs due to pathological scripts, the worker is terminated and a timeout finding is reported.

---

## 4. Security Architecture & Threat Model

PermAudit operates under an adversarial threat model where imported packages are assumed to be potentially malicious:

| Threat Vector | Mitigation Strategy |
|---|---|
| **Malicious Code Execution** | Code is never evaluated (`eval` and `Function` are banned). Analyzed scripts are treated strictly as static data strings. |
| **Archive Bomb / DOS** | Strict memory caps, uncompressed volume caps (100MB), file count limits (20k), and worker timeouts (60s). |
| **XSS via Report Display** | In UI, code snippets and file paths are injected strictly via `.textContent`. In exported HTML reports, all values undergo HTML-entity escaping. |
| **Data Leakage / Telemetry** | 100% offline. Zero external network calls. PermAudit's own manifest declares zero host and zero API permissions. |
| **Path Traversal Attacks** | Virtualized archive file paths remain inside memory maps and are never written to physical filesystem locations. |

---

## 5. Architectural Decision Records (ADR) Summary

- **ADR-0001: WebExtension MV3 with Dedicated Worker vs. Desktop CLI Only**  
  *Decision:* Build primary UI as a Firefox MV3 extension using a Web Worker, while keeping core logic runnable in Node.js.  
  *Rejected Alternatives:* (1) Electron app (excessive bloat, 150MB+ runtime), (2) CLI only (inaccessible to non-technical reviewers).
- **ADR-0002: Acorn AST Parsing vs. Regular Expressions / Tree-Sitter**  
  *Decision:* Use Acorn. Lightweight (~250KB), battle-tested, zero native compilation required, runs natively in browsers.  
  *Rejected Alternatives:* (1) Regex (fails completely on aliases/destructuring), (2) Tree-Sitter (requires WebAssembly/native bindings).
- **ADR-0003: Pure In-Memory Unpacking vs. OPFS / IndexedDB Storage**  
  *Decision:* Unpack files in memory using JSZip and discard on session end.  
  *Rejected Alternatives:* (1) IndexedDB caching (unnecessary privacy exposure for sensitive internal extensions).
