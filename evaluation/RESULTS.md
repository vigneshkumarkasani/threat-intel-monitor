# Synthetic classification benchmark

These hand-written examples test the classifier on a target CVE in each text. They do not estimate live accuracy or calibrate confidence scores.

**Accuracy** 36/36 (100.0%) · **Macro F1** 100.0%

| Actual label | Cases | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| cve | 12 | 100.0% | 100.0% | 100.0% |
| exploited | 12 | 100.0% | 100.0% | 100.0% |
| malware | 12 | 100.0% | 100.0% | 100.0% |

Macro F1 averages all three classes equally. Undefined ratios count as zero.

## Confusion matrix

Rows are actual labels. Columns are predictions. A missed target CVE counts as an error.

| Actual | cve | exploited | malware | missed |
|---|---:|---:|---:|---:|
| cve | 12 | 0 | 0 | 0 |
| exploited | 0 | 12 | 0 | 0 |
| malware | 0 | 0 | 12 | 0 |

## Misclassifications

None.
