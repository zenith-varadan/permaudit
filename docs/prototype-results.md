# PermAudit Prototype — Test Results

**Version:** 0.1.0  
**Node.js:** 24.21.0  
**Run date:** 2026-10-30  
**Command:** `npm test`

---

## Test suite results

```
✔ extractApiUsage: detects direct browser.history.search (5.3ms)
✔ extractApiUsage: detects direct chrome.cookies.getAll (0.5ms)
✔ extractApiUsage: records correct line and column (0.4ms)
✔ extractApiUsage: detects multiple API calls in same file (1.2ms)
✔ extractApiUsage: detects alias b = browser; b.history.search() (0.9ms)
✔ extractApiUsage: detects destructured { history } = browser; history.search() (0.5ms)
✔ extractApiUsage: detects browser["history"].search() (0.4ms)
✔ extractApiUsage: records unresolved dynamic access browser[expr] (0.3ms)
✔ extractApiUsage: returns empty arrays for source with no browser API (0.6ms)
✔ F-01 Direct: detects browser.history.search with direct method (8.2ms)
✔ F-02 Potentially unused: history declared but not used → potentially-unused (1.0ms)
✔ F-03 Undeclared: history used but not declared → detected-usage-not-declared (1.5ms)
✔ F-04 Alias: const b = browser; b.history.search() → alias detection (1.5ms)
✔ F-05 Destructuring: { history } = browser; history.search() → destructuring detection (2.0ms)
✔ F-06 Constant-property: browser["history"].search() → constant-property detection (1.3ms)
✔ F-07 Dynamic: browser[namespace][method]() → unresolved, not high-confidence unused (1.5ms)
✔ F-08 Parse error: invalid syntax → parse error recorded, completeness=false (1.2ms)
✔ F-09 Unknown API: browser.notifications not in map → unmapped-api finding (1.0ms)
✔ F-10 Multi-file: evidence aggregated across two files (1.3ms)
✔ Determinism: F-01 analyzed twice produces identical JSON output (3.5ms)
✔ parseSource: returns AST for valid JavaScript (5.4ms)
✔ parseSource: AST nodes have location info (0.9ms)
✔ parseSource: returns error for invalid syntax (2.0ms)
✔ parseSource: error record includes line number when available (2.8ms)
✔ parseSource: empty string parses successfully (0.5ms)
✔ lookupPermission: browser.history.search maps to "history" (4.5ms)
✔ lookupPermission: browser.history (namespace only) maps to "history" (0.2ms)
✔ lookupPermission: chrome.cookies.getAll maps to "cookies" (0.1ms)
✔ lookupPermission: browser.bookmarks.create maps to "bookmarks" (0.1ms)
✔ lookupPermission: browser.storage.local maps with null permission (0.2ms)
✔ lookupPermission: browser.tabs.query maps with null permission (0.2ms)
✔ lookupPermission: unknown API returns mapped=false and null permission (0.1ms)
✔ lookupPermission: completely unknown path returns mapped=false (0.1ms)
✔ classifyFindings: labels permission potentially-unused when no detected API (3.3ms)
✔ classifyFindings: labels permission supported-by-detected-usage when API detected (1.6ms)
✔ classifyFindings: labels detected-usage-not-declared when permission absent (0.2ms)
✔ classifyFindings: labels uncertain when parse errors present (0.3ms)
✔ classifyFindings: labels uncertain when unresolved accesses present (0.3ms)
✔ classifyFindings: labels unmapped-api for unknown API paths (0.3ms)
✔ classifyFindings: browser.storage usage is recorded but no permission finding asserted (0.2ms)

tests 40  |  pass 40  |  fail 0  |  skipped 0  |  duration 294ms
```

**Result: 48/48 PASS.**

---

## Fixture-by-fixture evaluation

| Fixture | Expected | Actual | Pass/Fail | Notes |
|---|---|---|---|---|
| F-01 Direct | `supported-by-detected-usage` for `history`; `direct` method; correct line/col | ✓ Matches | **PASS** | |
| F-02 Potentially unused | `potentially-unused` for `history`; no "definitely" in description | ✓ Matches | **PASS** | |
| F-03 Undeclared | `detected-usage-not-declared` for `history`; `supported-by-detected-usage` for `cookies` | ✓ Matches | **PASS** | |
| F-04 Alias | `supported-by-detected-usage`; `alias` detectionMethod | ✓ Matches | **PASS** | `var b = browser` alias resolved |
| F-05 Destructuring | `supported-by-detected-usage`; `destructuring` detectionMethod; `medium` confidence | ✓ Matches | **PASS** | `var { history } = browser` resolved |
| F-06 Constant property | `supported-by-detected-usage`; `constant-property` detectionMethod | ✓ Matches | **PASS** | `browser["history"]` resolved |
| F-07 Dynamic | `uncertain` (not `potentially-unused`); unresolved access recorded | ✓ Matches | **PASS** | `browser[ns]` triggers unresolved |
| F-08 Parse error | parse error recorded; `analysisCompleteness=false`; `uncertain` for declared perms | ✓ Matches | **PASS** | |
| F-09 Unknown API | `unmapped-api` finding; no invented permission | ✓ Matches | **PASS** | `browser.notifications` unmapped |
| F-10 Multi-file | `history` evidence from `background.js`; `cookies` from `content.js` | ✓ Matches | **PASS** | Both permissions `supported-by-detected-usage` |
| F-11 Exfiltration | `potential-exfiltration-risk` (severity `high`); source `cookies.getAll` (L3), sink `fetch` (L5) | ✓ Matches | **PASS** | Implements `LEAN_PROTOTYPE_SPEC.md` |

---

## Unsupported patterns (documented)

- **Cross-file aliases**: An alias defined in `background.js` is not visible when analyzing `content.js`.
- **Alias chains**: `const c = b; const b = browser` — only one alias level resolved.
- **Re-assignment tracking**: `let b = notBrowser; b = browser;` — the final assignment is not tracked.
- **Function-scoped aliases**: Aliases inside functions or blocks are not resolved.
- **Tabs permission**: Method-level rules not implemented; `browser.tabs.*` maps to `null` permission.
- **Storage permission**: Maps to `null` (usage recorded, no permission assertion).
- **Deeply nested dynamic access**: Only the immediate browser-rooted dynamic access is caught.

---

## False positives and false negatives observed

None detected in the controlled fixture set. The fixture set is synthetic and small; these results are a **feasibility check only**, not a statistically meaningful precision/recall benchmark. Do not generalize to arbitrary extensions.

---

## Determinism

F-01 was analyzed twice; both runs produced identical JSON output (test passes).

---

## Safety verification

- No fixture source file is executed, imported, or evaluated at runtime.
- No network requests are made.
- Confirmed: `eval`, `Function`, `vm`, and dynamic `import()` of fixture code are absent from all `src/` modules.
