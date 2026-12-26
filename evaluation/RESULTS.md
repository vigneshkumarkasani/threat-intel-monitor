# Synthetic classification benchmark

These hand-written examples test the classifier on a target CVE in each text. They do not estimate live accuracy or calibrate confidence scores.

**Accuracy** 28/36 (77.8%) · **Macro F1** 77.8%

| Actual label | Cases | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| cve | 12 | 66.7% | 66.7% | 66.7% |
| exploited | 12 | 83.3% | 83.3% | 83.3% |
| malware | 12 | 83.3% | 83.3% | 83.3% |

Macro F1 averages all three classes equally. Undefined ratios count as zero.

## Confusion matrix

Rows are actual labels. Columns are predictions. A missed target CVE counts as an error.

| Actual | cve | exploited | malware | missed |
|---|---:|---:|---:|---:|
| cve | 8 | 2 | 2 | 0 |
| exploited | 2 | 10 | 0 | 0 |
| malware | 2 | 0 | 10 | 0 |

## Misclassifications

- `cross-cve` — expected cve, predicted exploited
- `hypothetical-name` — expected cve, predicted malware
- `no-activity` — expected cve, predicted exploited
- `unrelated-headline` — expected cve, predicted malware
- `paraphrase` — expected exploited, predicted cve
- `observed-use` — expected exploited, predicted cve
- `malicious-software` — expected malware, predicted cve
- `multi-paragraph` — expected malware, predicted cve
