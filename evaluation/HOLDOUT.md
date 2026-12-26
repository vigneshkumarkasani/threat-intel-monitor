# Three-publisher holdout

Each case is a distinct article and CVE pair. See [sampling and limitations](MULTISOURCE.md).

| Publisher | Pairs | Exploited found | Recall | Precision | False positives |
|---|---:|---:|---:|---:|---:|
| The Hacker News | 86 | 26/26 | 100.0% | 96.3% | 1 |
| Security Affairs | 106 | 58/59 | 98.3% | 87.9% | 8 |
| Cyber Security News | 63 | 21/21 | 100.0% | 95.5% | 1 |
| All | 255 | 105/106 | 99.1% | 91.3% | 10 |

**Accuracy** 237/255 (92.9%) · **Macro F1** 87.2%

| Actual label | Cases | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| cve | 133 | 97.6% | 90.2% | 93.8% |
| exploited | 106 | 91.3% | 99.1% | 95.0% |
| malware | 16 | 70.6% | 75.0% | 72.7% |

Macro F1 averages all three classes equally. Undefined ratios count as zero.

## Confusion matrix

Rows are actual labels. Columns are predictions. A missed target CVE counts as an error.

| Actual | cve | exploited | malware | missed |
|---|---:|---:|---:|---:|
| cve | 120 | 8 | 5 | 0 |
| exploited | 1 | 105 | 0 | 0 |
| malware | 2 | 2 | 12 | 0 |

## Misclassifications

- `D-th-015-CVE-2021-38003` — expected malware, predicted exploited
- `D-sa-081-CVE-2025-7776` — expected cve, predicted exploited
- `D-sa-081-CVE-2025-8424` — expected cve, predicted exploited
- `D-sa-082-CVE-2025-7776` — expected cve, predicted exploited
- `D-sa-082-CVE-2025-8424` — expected cve, predicted exploited
- `D-sa-089-CVE-2018-0171` — expected exploited, predicted cve
- `D-sa-093-CVE-2025-54987` — expected cve, predicted exploited
- `D-sa-104-CVE-2025-8088` — expected malware, predicted cve
- `D-sa-107-CVE-2025-24311` — expected cve, predicted malware
- `D-sa-107-CVE-2025-24919` — expected cve, predicted malware
- `D-sa-107-CVE-2025-24922` — expected cve, predicted malware
- `D-sa-107-CVE-2025-25050` — expected cve, predicted malware
- `D-sa-107-CVE-2025-25215` — expected cve, predicted malware
- `D-sa-110-CVE-2025-21480` — expected cve, predicted exploited
- `D-sa-131-CVE-2025-41236` — expected cve, predicted exploited
- `D-sa-135-CVE-2025-1727` — expected cve, predicted exploited
- `D-cs-141-CVE-2026-45321` — expected malware, predicted cve
- `D-cs-160-CVE-2026-60004` — expected malware, predicted exploited
