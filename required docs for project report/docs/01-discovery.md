# PermAudit — Discovery Document
**Document ID:** DOC-01-DISCOVERY  
**Project:** PermAudit (WebExtension Permission & Security Auditor)  
**Author:** Varadan  
**Date:** October – November 2026  
**Status:** Approved / Finalized (Phase 4 — Submission & Seminar)

---

## 1. Discovery Brief

### 1.1 Background & Industry Context
Browser extensions (WebExtensions) are installed once and granted broad, persistent operating system and browser capabilities. On marketplaces like addons.mozilla.org (AMO) and the Chrome Web Store, millions of users rely on extensions for ad blocking, productivity, developer tooling, and password management.

However, the WebExtension security model relies primarily on **manifest-declared permissions**. When a user installs an extension, they receive a coarse-grained prompt (e.g., *"Access your data for all websites"*, *"Access browser history"*). 

### 1.2 The Core Problem
1. **Permission Bloat & Inertia:** Developers frequently over-declare permissions (e.g., requesting `<all_urls>`, `cookies`, and `history`) during early development or copy-pasted manifest templates, and never clean them up before submission.
2. **Superficial Review Tools:** Existing evaluation tools (such as Extension Auditor or permission risk scoring crates) only score the *manifest declaration list*. They treat an extension that declares `cookies` but never touches it the same as an extension actively dumping cookie databases.
3. **Malicious Data Exfiltration:** Malicious or compromised extensions read sensitive user data (`browser.cookies`, `browser.history`, `browser.storage`) and transmit it via background network requests (`fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`).
4. **Code Evasion:** Naive text-search or regular expression tools fail completely when developers alias namespaces (`const b = browser; b.cookies.getAll()`), destructure objects (`const { history } = browser`), or use constant computed properties (`browser["history"]`).

### 1.3 Target Audience & User Personas
- **Priya (Junior/Student Extension Developer):** Wants to audit her extension before submitting to AMO to adhere to Mozilla's least-privilege guidelines and pass store review without rejections.
- **Marcus (Enterprise IT Security Reviewer):** Needs to vet third-party vendor extensions for internal company allowlisting without blindly trusting manifest declarations.
- **Academic / Security Students:** Studying browser security mechanisms, static analysis, and extension privilege structures.

---

## 2. Ranked Assumptions List

The project technical hypotheses were ranked by risk and validated through prototype implementation:

| Rank | Assumption | Impact | Validation Method | Outcome |
|:---:|---|:---:|---|:---:|
| **1** | **AST parsing is required over regex:** Regular expressions cannot reliably track renamed namespaces or destructuring. | Critical | Built Acorn AST walker against 11 synthetic fixtures (F-01 to F-11). | **Validated** (Regex fails on aliases; AST succeeds). |
| **2** | **Zero-permission auditor architecture:** PermAudit can audit other extensions locally without requesting any browser permissions itself. | Critical | Built MV3 extension with zero `permissions` in `manifest.json`. | **Validated** (Passes its own audit). |
| **3** | **Co-occurrence heuristic detects exfiltration:** Correlating sensitive API reads with outbound network sinks in the same file identifies data leaks without heavy taint engines. | High | Evaluated on Fixture F-11 (`cookies.getAll` + `fetch`). | **Validated** (Accurately flagged with line evidence). |
| **4** | **In-memory archive handling prevents DOS:** Unpacking `.xpi` packages in memory with strict size and entry caps mitigates zip-bomb and parser exhaustion attacks. | High | Implemented JSZip in-memory parser with 20k entries / 100MB caps. | **Validated** (Safe and responsive). |
| **5** | **Offline static analysis is complete:** Static analysis without executing untrusted code provides defensible evidence without sandbox breakout risks. | High | 100% static AST traversal; zero `eval()` or runtime execution. | **Validated** (Complies with strict CSP). |
| **6** | **Competitive edge over `web-ext lint`:** Mozilla's official linter does not perform alias-resilient code-to-permission mapping or host narrowing. | Medium | Comparative benchmark against `web-ext lint` and naive `grep`. | **Validated** (PermAudit catches evasive patterns). |

---

## 3. Go / No-Go Decision Record

### Evaluation Gate
- **Decision Date:** October 30, 2026 (End of Prototype Validation)
- **Reviewer / Authority:** Project Author (Varadan) & Project Reviewer / Trainer
- **Decision:** **GO (Unanimous)**

### Decision Justification
1. **Feasibility Confirmed:** The prototype proved that Acorn-based static analysis cleanly identifies direct calls, aliases (`b = browser`), destructuring (`{ history } = browser`), and bracket notations in under 10ms per script.
2. **Exfiltration Detection Feasible:** Fixture F-11 verified that co-occurrence analysis reliably pinpoints source-to-sink data leaks with precise line numbers.
3. **Deterministic Output:** 48/48 automated tests passed with 100% determinism.
4. **Zero-Permission Novelty:** Delivering an auditor that itself requires zero browser permissions provides a strong, defensible USP for academic evaluation and developer trust.
