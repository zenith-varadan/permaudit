# PermAudit Synthetic Evaluation Results (36-Fixture Corpus)

- **Dataset type:** Synthetic, project-authored fixtures (not a real-world store sample)
- **Corpus size:** 36 extensions (43 permission decisions: 10 positive unused, 33 negative used)
- **Median analysis time:** 1.79 ms (p95: 3 ms)
- **Host narrowing agreement:** 3/3 (100.0%)

## Unused-Permission Detection vs Simple Regex Baseline

| Tool | Group | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **PermAudit** | A-well-scoped | 0 | 0 | 0 | 10 | 100.0% | 100.0% | 100.0% | 0.0% |
| Regex Baseline | A-well-scoped | 0 | 0 | 0 | 10 | 100.0% | 100.0% | 100.0% | 0.0% |
| **PermAudit** | B-over-privileged | 10 | 0 | 0 | 7 | 100.0% | 100.0% | 100.0% | 0.0% |
| Regex Baseline | B-over-privileged | 9 | 0 | 1 | 7 | 100.0% | 90.0% | 94.7% | 0.0% |
| **PermAudit** | C-evasive | 0 | 0 | 0 | 16 | 100.0% | 100.0% | 100.0% | 0.0% |
| Regex Baseline | C-evasive | 0 | 14 | 0 | 2 | 0.0% | 100.0% | 0.0% | 87.5% |
| **PermAudit** | **Overall** | **10** | **0** | **0** | **33** | **100.0%** | **100.0%** | **100.0%** | **0.0%** |
| Regex Baseline | Overall | 9 | 14 | 1 | 19 | 39.1% | 90.0% | 54.5% | 42.4% |

## Complementary Tool Check (Not Scored in Unused-Permission Matrix)

- **Mozilla `addons-linter`:** **N/A** for unused-permission F1 (different objective: manifest schema and policy validation). Executed across all 36 fixtures: 107 total lint messages, 0 unused-permission findings.

## Evaluation Limitations

- Synthetic fixtures only test known API/alias/evasion patterns; they do **not** measure real-world accuracy across arbitrary store extensions.
- Class balance is small (10 positive unused cases, 33 negative used cases).
- Ground truth labels were authored with the corpus rather than independently annotated.