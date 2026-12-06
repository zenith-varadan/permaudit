# PermAudit — Technical Prototype PRD

**Version:** 0.2  
**Status:** Draft for implementation and trainer review  
**Document type:** Prototype requirements — not the main product PRD  
**Project:** PermAudit  
**Purpose:** Validate the core static-analysis approach before committing to the full Firefox extension.

---

## 1. Executive summary

PermAudit is intended to help reviewers assess whether a Firefox WebExtension's declared API permissions are supported by evidence in its JavaScript source. The full product described in the main PRD is broader than this prototype.

This prototype will be a **working Node.js command-line proof of concept**. It will parse controlled extension fixtures with Acorn, identify selected WebExtension API references, compare detected API use with a small permission map, and produce evidence-backed results. It will also test a limited set of aliases and destructuring patterns and explicitly report cases it cannot resolve.

The prototype is deliberately more substantial than a parser demonstration, but it is not the finished Firefox extension. It will not import arbitrary XPI packages, recommend host permissions, or claim real-world accuracy.

## 2. Problem and hypothesis

### Problem statement

A manifest lists permissions requested by an extension, but the list alone does not show where the corresponding APIs are used in the supplied source code. Reviewers need a repeatable way to connect a permission decision to source evidence while distinguishing “not detected” from “proven unnecessary.”

### Technical hypothesis

A static JavaScript AST analyzer can map a defined subset of Firefox WebExtension API references to permission requirements and provide source-location evidence for controlled examples. A small alias-resolution layer may improve recognition over direct text matching.

This hypothesis remains unvalidated until the prototype tests have been run. It is not a claim that the approach is unique or accurate on arbitrary extensions.

## 3. Prototype goals

1. Use a real JavaScript parser (Acorn), not regular expressions or substring matching as the primary analyzer.
2. Extract recognizable WebExtension API member paths from JavaScript fixtures.
3. Map supported API paths to a deliberately small, documented permission map.
4. Detect fixture cases where a declared permission has supporting usage evidence, where usage is detected without the corresponding declared permission, and where no usage was detected in the analyzed fixture set.
5. Resolve a bounded set of same-file patterns: direct references, a simple namespace alias, object destructuring, and constant-string computed properties.
6. Include file name, line, column, API path, evidence type, and confidence/limitation notes in findings.
7. Mark parse failures and unresolved dynamic access explicitly.
8. Run repeatable automated tests and produce a machine-readable JSON report.
9. Keep all analysis local and never execute fixture source.

## 4. Non-goals

The prototype will not:

- Implement the Firefox extension UI, toolbar integration, or AMO packaging.
- Import or unpack arbitrary `.xpi` or `.zip` packages.
- Claim that a permission is definitely unnecessary solely because no use was detected.
- Implement complete JavaScript scope analysis, cross-file/inter-procedural analysis, or robust deobfuscation.
- Resolve arbitrary runtime-generated property names or downloaded code.
- Perform host-permission narrowing, source-to-sink analysis, malware detection, or vulnerability scoring.
- Send source or results to a network service.
- Establish novelty or production-grade precision/recall.

## 5. Users and workflow

**Primary users:** the project developer and the trainer/reviewer.

1. Run the prototype against the bundled, labelled fixture set.
2. Review each fixture's expected result and actual JSON output.
3. Inspect evidence locations and unresolved/parse-error records.
4. Run the automated test suite.
5. Record failures, false positives, false negatives, and unsupported patterns.
6. Use the results and trainer feedback to decide whether to proceed, revise scope, or stop before drafting the final main PRD.

No external user interviews have been completed. This prototype cannot substitute for user validation.

## 6. Technical approach

### 6.1 Runtime and dependencies

- Node.js LTS
- npm
- Acorn for parsing JavaScript into an AST
- acorn-walk for AST traversal
- Node.js built-in test runner (`node:test`) and assertions
- JSON for fixture manifests, expected outcomes, and reports

Dependencies should be pinned in `package-lock.json`. The prototype must have a documented install and test command. No browser-specific runtime is required for this phase.

### 6.2 Analysis pipeline

1. Load a fixture manifest and its listed JavaScript files from the local fixture directory.
2. Validate the fixture structure and read source files as text.
3. Parse each source file with Acorn and location tracking enabled.
4. Traverse the AST and extract supported API member paths rooted at `browser` or `chrome`.
5. Apply only the explicitly supported alias/destructuring/constant rules.
6. Record dynamic or unsupported API-like access as unresolved where it can reasonably be recognized.
7. Map detected API paths to required permissions using a small, documented mapping file.
8. Compare detected requirements with declared permissions.
9. Apply cautious result labels and attach source evidence.
10. Serialize the result as JSON and compare it against fixture expectations in automated tests.

**Important:** The analyzer reads source as text. It must not use `eval`, `Function`, dynamic imports of fixture files, or any method that executes the analyzed code.

### 6.3 Initial permission map

The first version should support only a small explicit mapping, such as:

- `browser.history.*` → `history`
- `browser.cookies.*` → `cookies`
- `browser.bookmarks.*` → `bookmarks`
- `browser.storage.*` → no required API permission in this prototype's rule model, but record usage
- `browser.tabs.*` → contextual/limited mapping; do not infer the `tabs` permission for every `tabs` API call without a specific rule

The map must document the rule and its limitations. Do not pretend that this small map covers the entire WebExtension API. Unknown APIs should be reported as unmapped rather than silently assigned a permission.

## 7. Functional requirements

| ID | Priority | Requirement | Acceptance test |
|---|---|---|---|
| PR-01 | Must | Read a valid fixture manifest and its declared permission list. | A valid fixture produces the exact declared-permission set. |
| PR-02 | Must | Parse JavaScript using Acorn with source locations. | Direct API fixture reports the correct file, line, and column. |
| PR-03 | Must | Detect supported direct API member paths rooted at `browser` or `chrome`. | `browser.history.search()` produces a `browser.history.search` evidence record. |
| PR-04 | Must | Map supported API paths to permissions using an explicit mapping file. | A `history` API use maps to `history`; unknown paths remain unmapped. |
| PR-05 | Must | Compare declared permissions and detected API requirements. | Tests distinguish supported declared use, detected-but-undeclared use, and no detected use. |
| PR-06 | Must | Use cautious language for absent usage evidence. | No detected reference yields “potentially unused in analyzed files,” never “definitely unnecessary.” |
| PR-07 | Must | Report parse failures without treating the failed file as fully analyzed. | Invalid syntax creates a parse-error record and lowers completeness. |
| PR-08 | Must | Record recognized unresolved dynamic access. | A dynamic member access fixture records uncertainty and prevents a high-confidence unused conclusion where relevant. |
| PR-09 | Must | Emit deterministic JSON results. | Identical fixture input produces equivalent output apart from any intentionally excluded timestamps. |
| PR-10 | Must | Run an automated test suite. | `npm test` exits successfully only when all expected fixture checks pass. |
| PR-11 | Should | Resolve a simple namespace alias, such as `const b = browser; b.history.search()`. | Alias fixture detects the same API path as the direct-use fixture. |
| PR-12 | Should | Resolve object destructuring for a supported namespace or method. | Destructuring fixture detects the expected API path, or reports the unsupported form explicitly. |
| PR-13 | Should | Resolve constant-string computed properties such as `browser["history"].search()`. | Constant-property fixture detects the expected API path. |
| PR-14 | Should | Include a concise text summary alongside JSON. | CLI prints counts for parsed files, detected APIs, findings, parse errors, and unresolved accesses. |
| PR-15 | Could | Compare results with a simple substring-search baseline. | Evaluation note records which controlled patterns the baseline and AST analyzer detect; no claim is made without actual results. |

## 8. Controlled fixture suite

Fixtures must be harmless, synthetic, version-controlled, and labelled with expected outcomes. Each fixture should contain a manifest, one or more source files, and expected-result data.

| ID | Scenario | Example pattern | Expected behavior |
|---|---|---|---|
| F-01 | Direct API use | `browser.history.search(...)` with `history` declared | Detect API path and attach line/column evidence; permission is supported by detected use. |
| F-02 | Potentially unused permission | `history` declared; no history API reference in the complete supplied fixture | Report potentially unused within the analyzed files. |
| F-03 | Permission missing from manifest | History API use with no `history` declaration | Report detected API requirement not declared, according to the prototype map. |
| F-04 | Namespace alias | `const b = browser; b.history.search(...)` | Resolve the alias if implemented; otherwise produce an explicit unsupported-pattern result and fail the fixture's required expectation. |
| F-05 | Object destructuring | `const { history } = browser; history.search(...)` | Resolve the supported destructuring form or explicitly record the limitation. The exact supported form must be documented. |
| F-06 | Constant computed property | `browser["history"].search(...)` | Resolve a literal property name; do not generalize to arbitrary dynamic properties. |
| F-07 | Dynamic/unresolved access | `browser[namespace][method](...)` where values cannot be resolved statically | Record unresolved access when recognized; do not make a high-confidence unused claim for affected permissions. |
| F-08 | Parse error | Invalid JavaScript syntax | Record the file and parser error; analysis completeness is false or reduced. |
| F-09 | Unknown API | A member path not covered by the permission map | Record the API path as unmapped; do not invent a permission requirement. |
| F-10 | Multiple files | A permission's evidence occurs in a second listed file | Aggregate evidence across all supplied files and preserve each location. |

The prototype should implement and test F-01 through F-08 as the minimum useful suite. F-09 and F-10 are strongly recommended if they do not materially delay the first run.

## 9. Finding model and output format

Every run should return a JSON object with:

- `prototypeVersion`
- `fixtureId`
- `declaredPermissions`
- `detectedApis`
- `findings`
- `parseErrors`
- `unresolvedAccesses`
- `analysisCompleteness`
- `limitations`

Each detected API evidence record should include:

- `file`
- `line`
- `column`
- `apiPath`
- `requiredPermission` (string or `null` when unmapped)
- `detectionMethod` (for example `direct`, `alias`, `destructuring`, `constant-property`)
- `confidence` (`high`, `medium`, or `low`) with documented rules

Finding labels for this prototype:

- **Supported by detected usage** — a mapped API reference was found.
- **Detected usage not declared** — a mapped API requirement was found but is absent from the fixture manifest.
- **Potentially unused in analyzed files** — no supporting reference was detected in the supplied files, and no relevant unresolved/parse issue invalidates that conclusion.
- **Uncertain** — parse errors or unresolved patterns prevent a reliable conclusion.
- **Unmapped API** — API-like usage was detected but the prototype has no permission rule for it.

These labels describe static evidence only. They do not prove runtime behavior or actual necessity.

## 10. Non-functional and safety requirements

- **Local-only:** no network requests, telemetry, cloud services, or remote APIs.
- **No execution:** never execute, import, evaluate, or render fixture source as active code.
- **Deterministic:** identical inputs yield equivalent analysis output.
- **Traceable:** every positive usage finding includes source location and detection method.
- **Honest uncertainty:** parse failures and unresolved patterns are visible in both output and summary.
- **Maintainable:** separate parsing, API extraction, permission mapping, result classification, and reporting into small modules.
- **Reproducible:** dependencies are locked; README documents supported Node.js version, install, run, and test commands.
- **Safe fixtures:** no real credential collection, data exfiltration, or external endpoints.

## 11. Suggested repository structure

```text
permaudit-prototype/
├── package.json
├── package-lock.json
├── README.md
├── src/
│   ├── analyze-fixture.js
│   ├── parse-source.js
│   ├── extract-api-usage.js
│   ├── resolve-limited-aliases.js
│   ├── permission-map.js
│   ├── classify-findings.js
│   └── report-json.js
├── data/
│   └── api-permission-map.json
├── fixtures/
│   ├── F-01-direct/
│   ├── F-02-potentially-unused/
│   ├── F-03-undeclared/
│   ├── F-04-alias/
│   ├── F-05-destructuring/
│   ├── F-06-constant-property/
│   ├── F-07-dynamic/
│   ├── F-08-parse-error/
│   └── expected/
├── test/
│   ├── parser.test.js
│   ├── api-extraction.test.js
│   ├── permission-mapping.test.js
│   ├── uncertainty.test.js
│   └── fixture-suite.test.js
└── docs/
    ├── limitations.md
    └── prototype-results.md
```

The structure is a proposal; adjust it to the implementation without expanding the prototype into the full product architecture.

## 12. Test and evaluation plan

### Required checks

1. Install from the lockfile on the target development environment.
2. Run the complete automated suite.
3. Verify every fixture's expected API path, permission classification, and evidence location.
4. Verify parse errors and unresolved patterns remain visible.
5. Verify no fixture source is executed and no network request is made.
6. Repeat the test run and confirm deterministic results.
7. Record every failing test before fixing it; do not report a test as passed without running it.

### Evaluation note

Record the following for each fixture:

- Expected result and actual result
- Pass/fail
- Detected API paths and required permissions
- Evidence locations
- Parse errors and unresolved accesses
- False positives, false negatives, or unsupported cases
- Any difference from the substring-search baseline, if that optional baseline is implemented

This small synthetic suite is a **feasibility check**, not a statistically meaningful real-world benchmark. Do not claim a precision, recall, or uniqueness result from it.

## 13. Definition of done

The prototype is ready for trainer review when:

- The source code and fixture suite are present in the repository.
- The required fixtures run through the actual Acorn-based analyzer.
- Automated tests have been run and their real output recorded.
- Findings contain traceable evidence and cautious labels.
- Parse failures and unresolved cases are visible rather than silently ignored.
- The README gives exact install, run, and test commands.
- Known limitations and failed cases are documented.
- No claim of production readiness, real-world accuracy, or uniqueness is made.

If any required test is still failing, the prototype may still be reviewed as a work in progress, but it must be labelled accordingly.

## 14. Trainer review checklist

1. Is this prototype sufficiently technical to validate the core AST-analysis assumption?
2. Are the selected API-to-permission mappings correct and appropriately limited?
3. Are the evidence fields and finding labels clear and defensible?
4. Should alias and destructuring resolution be required before moving to the main PRD?
5. Are the unresolved-access and parse-error safeguards adequate for this phase?
6. Which fixture or technical risk should be addressed next?
7. Does the proposed combination merit further investigation after comparison with existing tools, without claiming uniqueness prematurely?

## 15. Relationship to the main PRD and next decision

This document refines the prototype phase only. **The existing main PermAudit PRD remains unchanged and unapproved.**

After the prototype is implemented, tested, and reviewed with the trainer:

1. Add the actual test results and limitations to the prototype results note.
2. Record trainer feedback and decisions.
3. Revise the scope and technical assumptions based on evidence.
4. Only then update and finalize the main PRD, including priorities, acceptance criteria, architecture, and evaluation scope.

**Current status:** requirements drafted; implementation and passing test results are not established by this document.
