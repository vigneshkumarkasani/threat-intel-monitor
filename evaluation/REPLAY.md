# Historical report replay

The Hacker News · June–September 2024 · headline and Atom excerpt only.
The labels describe what the text reports about the specified CVE.

**Accuracy** 73/76 (96.1%) · **Macro F1** 96.2%

| Actual label | Cases | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| cve | 46 | 93.9% | 100.0% | 96.8% |
| exploited | 20 | 100.0% | 85.0% | 91.9% |
| malware | 10 | 100.0% | 100.0% | 100.0% |

Macro F1 averages all three classes equally. Undefined ratios count as zero.

## Confusion matrix

Rows are actual labels. Columns are predictions. A missed target CVE counts as an error.

| Actual | cve | exploited | malware | missed |
|---|---:|---:|---:|---:|
| cve | 46 | 0 | 0 | 0 |
| exploited | 3 | 17 | 0 | 0 |
| malware | 0 | 0 | 10 | 0 |

## Misclassifications

- `a10-CVE-2024-6670` — expected exploited, predicted cve
- `a14-CVE-2024-40766` — expected exploited, predicted cve
- `a22-CVE-2023-38831` — expected exploited, predicted cve
