# PermAudit — Test Strategy & Quality Assurance Plan
**Document ID:** DOC-09-TEST-STRATEGY  
**Project:** PermAudit (Firefox Extension Permission & Security Auditor)  
**Author:** Varadan  
**Date:** November 2026  
**Status:** Approved / Canonical (Phase 4 — Submission & Seminar)

---

## 1. Quality Strategy & Objectives

The PermAudit testing framework ensures that static analysis results are **accurate, deterministic, and safe**. Because PermAudit evaluates untrusted extension packages, tests must prove that the tool resists hostile input (zip bombs, syntax errors, dynamic evasion) and produces zero false clean bills of health.

### Core Testing Objectives
1. **100% Determinism:** Multiple runs over the same package must yield identical JSON finding outputs.
2. **Defensible Evidence:** Every positive usage assertion must point to an exact file, line, and column.
3. **Safe Failure Handling:** Syntax errors and dynamic property accesses must trigger **Uncertain** findings without crashing or hanging.
4. **Comprehensive Fixture Validation:** Validate all 11 synthetic PRD scenarios (F-01 through F-11).

---

## 2. Test Levels & Execution

```
+--------------------------------------------------------------------------+
|                            Test Suite Layers                             |
|                                                                          |
|  [Layer 1: Unit Tests]         Node Test Runner (parser, aliases, rules)  |
|  [Layer 2: Fixture Tests]      F-01 to F-11 Deterministic Regression     |
|  [Layer 3: UI / E2E Tests]     Playwright Headless Browser Tests         |
|  [Layer 4: Robustness & DOS]   Zip bombs, 10MB scripts, invalid manifests|
|  [Layer 5: Baseline Benchmarks]`web-ext lint` and Substring `grep`       |
+--------------------------------------------------------------------------+
```

### 2.1 Layer 1: Unit Tests (`node:test`)
- `parser.test.js`: Verifies Acorn AST parsing, location metadata, hashbang support, and syntax error interception.
- `api-extraction.test.js`: Validates member expression extraction for direct `browser.*` and `chrome.*` paths.
- `permission-mapping.test.js`: Verifies dictionary lookups for mapped, unmapped, and contextual APIs.
- `uncertainty.test.js`: Confirms dynamic access (`browser[ns]`) produces unresolved records rather than false unused claims.
- `exfiltration.test.js`: Validates co-occurrence detection of sensitive reads (`cookies.getAll`) and network sinks (`fetch`).

### 2.2 Layer 2: Fixture Regression Suite (`test/fixture-suite.test.js`)
Evaluates the full end-to-end analyzer against 11 labelled test fixtures:

| Fixture ID | Scenario Name | Target Pattern | Expected Result |
|---|---|---|---|
| **F-01** | Direct API Use | `browser.history.search()` | Supported by detected usage (`history`). |
| **F-02** | Potentially Unused | `history` declared; no code use | Flagged as `potentially-unused`. |
| **F-03** | Undeclared API | `history` called; not in manifest | Flagged as `detected-usage-not-declared`. |
| **F-04** | Namespace Alias | `const b = browser; b.history.search()` | Alias resolved; `history` supported. |
| **F-05** | Object Destructure | `const { history } = browser;` | Destructuring resolved; `history` supported. |
| **F-06** | Constant Computed | `browser["history"].search()` | Constant property resolved. |
| **F-07** | Dynamic Unresolved | `browser[ns][method]()` | Flagged as `uncertain`; unresolved access recorded. |
| **F-08** | Parse Error | Syntax error in script | Parse error captured; completeness = `false`. |
| **F-09** | Unmapped API | `browser.notifications` (not in map) | Flagged as `unmapped-api`; no fake permission invented. |
| **F-10** | Multi-File | `history` in file A, `cookies` in file B | Evidence aggregated across all files. |
| **F-11** | Data Exfiltration | `cookies.getAll` + `fetch()` in same file | Flagged as `potential-exfiltration-risk` (High severity). |

*Status:* **48/48 tests passing deterministically.**

### 2.3 Layer 3: Browser UI E2E Tests (`test/playwright-test.mjs`)
- Runs automated Playwright tests on Firefox to confirm popup rendering, tab switching (Presets, Folder, Custom Code), button interactivity, and DOM evidence display without console errors.

### 2.4 Layer 4: Robustness & DOS Resistance
- **Oversized Script:** Test fixture with a 12 MB JavaScript bundle triggers file-size cap rejection.
- **Zip Bomb Simulation:** Archive with recursive directory nesting or $> 20,000$ files stops analysis immediately.
- **Worker Watchdog:** Pathological regular expressions or infinite loops in user scripts are killed after 60 seconds.

---

## 3. Requirements Traceability Matrix

| Requirement | Description | Implementation File | Verification Test |
|---|---|---|---|
| **FR-01, FR-02** | Archive Ingestion & In-Memory Unpack | `src/core/unpack.js` | `test/unpack.test.js` |
| **FR-03, FR-04** | Defensive Limits & No Execution | `src/core/unpack.js`, `parse-source.js` | `test/parser.test.js` |
| **FR-05, FR-06** | Manifest Parsing & Host Match Split | `src/core/manifest-parser.js` | `test/fixture-suite.test.js` |
| **FR-09, FR-10** | Acorn AST Parsing & Direct Extraction | `src/parse-source.js`, `extract-api-usage.js` | `test/api-extraction.test.js` |
| **FR-11, FR-12** | Alias, Destructure & Dynamic Handling | `src/resolve-limited-aliases.js` | `test/uncertainty.test.js` |
| **FR-14, FR-15** | Unused & Undeclared Detection | `src/classify-findings.js` | `test/fixture-suite.test.js` (F-02, F-03) |
| **FR-18** | Exfiltration Co-occurrence Risk | `src/detect-exfiltration.js` | `test/exfiltration.test.js` (F-11) |
| **FR-21, FR-22** | Deterministic JSON & Safe HTML Export | `src/report-json.js`, `generate-html-report.js` | `test/html-report.test.js` |

---

## 4. Severity Definitions & Release Criteria

### Finding Severity Levels
- **Critical / High:** Potential data exfiltration (sensitive read + network sink) or undeclared API usage that breaks browser sandbox policies.
- **Medium:** Declared but unused permissions (permission bloat) or over-broad host access (`<all_urls>`).
- **Low / Info:** Unmapped API namespaces, information-only storage usage, or dynamic syntax uncertainty.

### Release Gate Criteria (Phase 4 Exit)
1. **0 Test Failures:** `npm test` must output `48 passed, 0 failed`.
2. **0 Uncaught Worker Exceptions:** Worker must handle malformed scripts gracefully.
3. **Deterministic Report:** Two consecutive runs on Fixture F-01 must produce bit-identical JSON.
4. **Self-Audit Clean:** PermAudit's own manifest produces 0 permission findings.
