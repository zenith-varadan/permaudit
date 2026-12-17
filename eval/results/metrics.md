# PermAudit Evaluation Results (36-Fixture Corpus)

- **Corpus size:** 36 extensions (43 declared-permission decisions)
- **Median analysis time:** 5.38 ms (p95: 58.86 ms)
- **Host narrowing agreement:** 3/3 (100.0%)

## Unused-Permission Detection Comparison

| Tool | Group | Precision | Recall | F1 | False Positive Rate (FPR) |
|---|---|:---:|:---:|:---:|:---:|
| **PermAudit** | A-well-scoped | 100.0% | 100.0% | 100.0% | 0.0% |
| Grep Baseline | A-well-scoped | 100.0% | 100.0% | 100.0% | 0.0% |
| addons-linter | A-well-scoped | 100.0% | 100.0% | 100.0% | 0.0% |
| **PermAudit** | B-over-privileged | 100.0% | 100.0% | 100.0% | 0.0% |
| Grep Baseline | B-over-privileged | 100.0% | 90.0% | 94.7% | 0.0% |
| addons-linter | B-over-privileged | 100.0% | 0.0% | 0.0% | 0.0% |
| **PermAudit** | C-evasive | 100.0% | 100.0% | 100.0% | 0.0% |
| Grep Baseline | C-evasive | 0.0% | 100.0% | 0.0% | 87.5% |
| addons-linter | C-evasive | 100.0% | 100.0% | 100.0% | 0.0% |
| **PermAudit** | **Overall** | **100.0%** | **100.0%** | **100.0%** | **0.0%** |
| Grep Baseline | Overall | 39.1% | 90.0% | 54.5% | 42.4% |
| addons-linter | Overall | 100.0% | 0.0% | 0.0% | 0.0% |