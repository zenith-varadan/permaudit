# PermAudit — Product Requirements Document (PRD)
**Document ID:** DOC-03-PRD  
**Project:** PermAudit (Firefox Extension Permission & Security Auditor)  
**Version:** 1.0  
**Author:** Varadan  
**Date:** November 2026  
**Status:** Approved / Finalized (Phase 4 — Submission & Seminar)

---

## 1. Executive Summary

**PermAudit** is an evidence-based, static-analysis security auditor for Firefox WebExtensions. Running locally inside a zero-permission Manifest V3 extension, it empowers developers, auditors, and administrators to inspect `.xpi` or `.zip` extension packages, verify whether declared permissions are genuinely utilized by source code, detect undeclared restricted API access, recommend host-permission narrowing, and flag dangerous data exfiltration channels.

PermAudit operates 100% offline, requires **zero browser permissions**, and never executes analyzed code.

---

## 2. Problem Statement & Value Proposition

### The Problem
Browser extensions possess high privileges, often holding persistent access to session cookies, browsing history, and page content. Today, review workflows suffer from critical gaps:
1. Manifest review tools score permissions in a vacuum without inspecting underlying JavaScript source.
2. Official linters (e.g., `web-ext lint`) focus on manifest validation and known bad practices, failing to resolve aliased namespaces or destructuring patterns.
3. Developers routinely over-privilege extensions because stripping unused permissions without breaking functionality is tedious without automated code evidence.

### The PermAudit Solution
- **Code-Level Verification:** Directly connects every declared permission to source code line and column evidence.
- **Obfuscation & Alias Resilience:** Tracks namespace aliases (`const b = browser`), object destructuring (`const { cookies } = browser`), and bracket access (`browser["cookies"]`).
- **Co-occurrence Exfiltration Detection:** Alerts on sensitive source reads (`cookies`, `history`, `storage`) accompanied by network sinks (`fetch`, `xhr`, `websocket`, `sendBeacon`).
- **Least-Privilege Host Narrowing:** Analyzes outbound URLs to propose replacing broad wildcards (`<all_urls>`) with minimal target domains.
- **Zero-Permission Guarantee:** PermAudit audits itself cleanly, setting a new benchmark for auditor security.

---

## 3. User Personas & Core Workflows

### Persona 1: Priya (Junior Add-on Developer)
- **Goal:** Clean up extension permissions prior to submitting to addons.mozilla.org (AMO).
- **Workflow:**
  1. Priya drags her draft `package.xpi` into PermAudit's full-tab interface.
  2. PermAudit reveals that `history` is declared but completely unused (High confidence).
  3. She notes that `tabs` is only used to query active tabs, requiring no privileged tab permissions.
  4. She removes `history` and `<all_urls>` from `manifest.json`, re-audits, and submits a clean add-on.

### Persona 2: Marcus (Enterprise Security Assessor)
- **Goal:** Validate an enterprise-approved vendor extension before whitelisting.
- **Workflow:**
  1. Marcus imports the vendor package into PermAudit.
  2. PermAudit flags a **High Severity Alert**: sensitive cookie reads (`chrome.cookies.getAll`) on Line 14 co-occur with a background `fetch()` sink on Line 22.
  3. Marcus exports the offline HTML report and requests a security review from the vendor.

---

## 4. Feature Specifications & Capabilities

### 4.1 Package Ingestion & Safe Unpacking
- Accepts `.xpi` and `.zip` archives via Drag-and-Drop or File Picker.
- In-memory extraction via JSZip with defensive resource limits:
  - Max entries: 20,000.
  - Max uncompressed archive size: 100 MB.
  - Max single file size: 10 MB.
  - Web Worker watchdog timeout: 60 seconds.

### 4.2 Manifest & Entry-Point Discovery
- Automatically extracts and normalizes permissions from Manifest V2 and Manifest V3.
- Resolves all executable code paths:
  - `background.scripts`, `background.page`, `background.service_worker`.
  - `content_scripts[].js`.
  - Action/popup/options HTML files and their `<script src>` dependencies.

### 4.3 Static AST Analyzer (Acorn Engine)
- Parses files into standard ESTree ASTs using Acorn with location data enabled.
- Traverses code using `acorn-walk` without executing code.
- Supported resolution patterns:
  - Direct member chains: `browser.history.search()`, `chrome.cookies.getAll()`.
  - Simple namespace aliases: `const b = browser; b.history.search()`.
  - Object destructuring: `const { cookies } = browser; cookies.getAll()`.
  - Constant property access: `browser["history"].search()`.
  - Unresolved dynamic access: `browser[var1][var2]()` explicitly flagged as **Uncertain**.

### 4.4 Finding Model & Taxonomy

| Finding Type | Severity | Description | Evidence Provided |
|---|:---:|---|---|
| **POTENTIAL_EXFILTRATION_RISK** | High | Sensitive API read co-occurs with an outbound network sink in the same script. | Source API, sink function, exact lines, and file. |
| **UNDECLARED_PERMISSION** | High | Restricted API called in code but omitted from manifest declarations. | API path, file name, line, column, snippet. |
| **UNUSED_PERMISSION** | Medium | Manifest declares permission, but no usage evidence was detected across all reachable files. | Declared permission, list of parsed files, search methodology. |
| **BROAD_HOST** | Medium | Wildcard host permission (`<all_urls>`) declared where evidence matches a narrower set of domains. | Declared pattern, suggested domains, URL call snippets. |
| **UNCERTAIN** | Low / Info | Dynamic property access or parse failure prevents deterministic conclusion. | File name, line, expression snippet. |

### 4.5 Confidence Scoring Engine
Every finding is scored to prevent false accusations:
- **High Confidence:** Direct literal call in a reachable, successfully parsed file; or zero references across all files with zero dynamic ambiguities.
- **Medium Confidence:** Finding relied on alias/destructuring resolution, contextual heuristic (e.g., `tabs`), or template literal URL evaluation.
- **Low Confidence:** Unresolved dynamic expressions (`browser[expr]`), parse failures in secondary files, or minified/obfuscated structures.

---

## 5. User Interface & Reporting

- **Full-Tab Dashboard:** Clean, distraction-free audit dashboard with dark/light mode support.
- **Summary Metrics:** Total files analyzed, permissions declared vs. used, security alert banners.
- **Interactive Evidence Viewer:** Expandable finding cards showing code snippets, exact line highlights, and confidence trails.
- **Export Capabilities:**
  - **JSON Report:** Deterministic, machine-readable format for CI/CD integration.
  - **Standalone HTML Report:** Self-contained, responsive report file containing zero remote CDN links and full XSS sanitization for offline sharing.
