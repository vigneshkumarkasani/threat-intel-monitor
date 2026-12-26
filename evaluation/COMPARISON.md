# Exploitation precision and recall

See [sampling and limitations](PRECISION.md). Counts are article–CVE pairs.

| Publisher | Version | Hits | False positives | Misses | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|
| The Hacker News | 260c1b9 | 54 | 1 | 3 | 98.18% | 94.74% |
| The Hacker News | Revised | 54 | 1 | 3 | 98.18% | 94.74% |
| Security Affairs | 260c1b9 | 36 | 0 | 0 | 100.00% | 100.00% |
| Security Affairs | Revised | 36 | 0 | 0 | 100.00% | 100.00% |
| Cyber Security News | 260c1b9 | 10 | 1 | 1 | 90.91% | 90.91% |
| Cyber Security News | Revised | 10 | 1 | 1 | 90.91% | 90.91% |
| All | 260c1b9 | 100 | 2 | 4 | 98.04% | 96.15% |
| All | Revised | 100 | 2 | 4 | 98.04% | 96.15% |

## Revised classifier across all labels

**Accuracy** 254/260 (97.7%) · **Macro F1** 96.8%

| Actual label | Cases | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| cve | 137 | 97.8% | 99.3% | 98.6% |
| exploited | 104 | 98.0% | 96.2% | 97.1% |
| malware | 19 | 94.7% | 94.7% | 94.7% |

Macro F1 averages all three classes equally. Undefined ratios count as zero.

## Confusion matrix

Rows are actual labels. Columns are predictions. A missed target CVE counts as an error.

| Actual | cve | exploited | malware | missed |
|---|---:|---:|---:|---:|
| cve | 136 | 1 | 0 | 0 |
| exploited | 3 | 100 | 1 | 0 |
| malware | 0 | 1 | 18 | 0 |

## Misclassifications

- `G-th-005-CVE-2026-26980` — expected malware, predicted exploited
- `G-th-029-CVE-2026-0300` — expected exploited, predicted cve
- `G-th-043-CVE-2026-28950` — expected exploited, predicted cve
- `G-th-072-CVE-2025-66376` — expected exploited, predicted malware
- `G-cs-196-CVE-2025-60727` — expected cve, predicted exploited
- `G-cs-206-CVE-2025-54068` — expected exploited, predicted cve
