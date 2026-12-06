# PermAudit — Sprint Plan & Milestones
**Document ID:** DOC-10-SPRINT-PLAN  
**Project:** PermAudit (Firefox Extension Permission & Security Auditor)  
**Author:** Varadan  
**Date:** November 2026  
**Status:** In Progress / Current (Phase 4 — Submission & Seminar)

---

## 1. 4-Phase Milestone Schedule

PermAudit follows a structured 4-phase development roadmap designed to maintain academic rigor, verifiable test evidence, and incremental safety:

```
+--------------------------------------------------------------------------+
| Phase 1: Planning & Foundation (Weeks 1-2)               [COMPLETED]     |
| - Feasibility prototype (Node.js CLI + Acorn parser)                     |
| - 11 Fixtures (F-01 to F-11) built & validated (48/48 tests green)       |
| - Foundation documentation & Go/No-Go decision recorded                  |
+--------------------------------------------------------------------------+
                                     │
                                     ▼
+--------------------------------------------------------------------------+
| Phase 2: Theory to Practical (Week 2)                    [COMPLETED]     |
| - Firefox MV3 extension shell with zero-permission manifest              |
| - In-browser engine port & Web Worker isolation                          |
| - Preset scenarios, folder scan, and custom code auditing                |
| - HTML visual report generator & Playwright UI tests                     |
+--------------------------------------------------------------------------+
                                     │
                                     ▼
+--------------------------------------------------------------------------+
| Phase 3: Final Testing, Hardening & Cross-Check (Week 3) [COMPLETED]     |
| - Determinism verification (identical JSON across repeated runs)         |
| - Safety limits enforcement (zip bomb guards, 10MB file caps, watchdog)  |
| - Baseline comparisons against web-ext lint and naive grep               |
| - Quality cross-check and limitations documentation                      |
+--------------------------------------------------------------------------+
                                     │
                                     ▼
+--------------------------------------------------------------------------+
| Phase 4: Submission & Seminar (Current Phase)            [ACTIVE]        |
| - Canonical documentation suite (Discovery, PRD, Arch, Bible, Test Plan) |
| - Final report compilation & delivery packaging                          |
| - Trainer presentation, offline demo rehearsal & project defense         |
+--------------------------------------------------------------------------+
```

---

## 2. Sprint Backlog & Work Breakdown

| Task ID | Epic | Task Description | Estimate | Status |
|---|---|---|:---:|:---:|
| **TSK-01** | Foundation | Implement Acorn AST parsing with location tracking | 3 pts | ✅ Completed |
| **TSK-02** | Scope Engine | Implement top-level alias tracker (`const b = browser`) | 5 pts | ✅ Completed |
| **TSK-03** | Scope Engine | Implement object destructuring (`{ history } = browser`) | 5 pts | ✅ Completed |
| **TSK-04** | Rules Engine | Build API permission mapping dictionary | 3 pts | ✅ Completed |
| **TSK-05** | Security | Implement source-to-sink exfiltration co-occurrence (F-11) | 5 pts | ✅ Completed |
| **TSK-06** | Extension | Create zero-permission Firefox MV3 manifest & popup UI | 3 pts | ✅ Completed |
| **TSK-07** | Extension | Implement in-browser AST engine with Web Worker | 8 pts | ✅ Completed |
| **TSK-08** | Reporting | Build standalone offline HTML report generator | 5 pts | ✅ Completed |
| **TSK-09** | Testing | Implement 48 deterministic unit & fixture tests | 5 pts | ✅ Completed |
| **TSK-10** | Testing | Build automated Playwright UI test suite | 5 pts | ✅ Completed |
| **TSK-11** | Documentation| Author canonical Phase 4 report docs (01-11 + TECH_BIBLE) | 8 pts | 🔄 Active |
| **TSK-12** | Submission | Final rehearsal of offline 2-minute demo & defense Q&A | 3 pts | ⏳ Next |

---

## 3. Project Risk Register & Mitigation Log

| Risk ID | Risk Description | Severity | Probability | Mitigation Strategy | Status |
|:---:|---|:---:|:---:|---|:---:|
| **RSK-01** | `web-ext lint` covers similar scope | High | Low | **Mitigated:** Baseline testing showed `web-ext lint` misses aliased calls (`b = browser`) and destructuring; PermAudit uniquely resolves these. | Closed |
| **RSK-02** | Dynamic code defeats static AST | High | Medium | **Mitigated:** Flag unresolved dynamic accesses (`browser[ns]`) as **Uncertain** instead of claiming false safety. | Closed |
| **RSK-03** | Memory exhaustion from large archives | Medium | Medium | **Mitigated:** Enforce hard 100MB unpack limit, 10MB per-file cap, and 60s worker watchdog timer. | Closed |
| **RSK-04** | Firefox MV3 CSP blocks worker analysis | High | Low | **Mitigated:** Analysis engine bundled as pure self-contained JavaScript without dynamic imports or `eval()`. | Closed |
| **RSK-05** | Presentation / Demo failure in offline exam room | High | Low | **Mitigated:** PermAudit requires 0 internet connections and has self-contained presets for offline 1-click demos. | Closed |

---

## 4. Phase 4 Exit & Submission Criteria

1. All required project report documents present and cross-referenced.
2. `npm test` passes with 48/48 tests green.
3. Offline demo runs cleanly 3 consecutive times in Firefox Developer Edition.
4. Trainer Q&A defense answers rehearsed (covering limitations, AST rationale, and baseline comparisons).
