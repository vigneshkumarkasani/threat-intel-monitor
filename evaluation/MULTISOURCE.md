# How often does the monitor catch reported exploitation?

This archive describes [version 260c1b9](https://github.com/vigneshkumarkasani/threat-intel-monitor/tree/260c1b9ae4ab58cf5c6c0ca51733e40f4f648b9c). The [precision and recall evaluation](PRECISION.md) covers the newer rules and fresh articles.

The classifier caught **105 of 106 exploitation cases** in 189 previously unused articles from three publishers. It missed one case and flagged ten others incorrectly. That gives **99.1% recall and 91.3% precision**. The [previous classifier](https://github.com/vigneshkumarkasani/threat-intel-monitor/tree/2ec28a59615a63388db878d79e9d544c6659bd40) made the same predictions on this holdout. The improvements showed up in the earlier rounds.

| Publisher | Articles | Article–CVE pairs | Exploited found | Recall | Precision |
|---|---:|---:|---:|---:|---:|
| The Hacker News | 66 | 86 | 26/26 | 100.0% | 96.3% |
| Security Affairs | 73 | 106 | 58/59 | 98.3% | 87.9% |
| Cyber Security News | 50 | 63 | 21/21 | 100.0% | 95.5% |
| **Total** | **189** | **255** | **105/106** | **99.1%** | **91.3%** |

[All class metrics and errors](HOLDOUT.md) · [Holdout links and predictions](multisource.jsonl) · [Development links and predictions](development.jsonl)

## What changed

The classifier recognizes qualified reports of past activity, observed attempts and incident timelines. It can connect a shared claim to several IDs listed later. It treats these inferences as indirect evidence and filters out some references to malware scanners and hypothetical impact. The rules use the article text, without a publisher or CVE lookup. KEV enrichment and Telegram delivery are outside the evaluation.

Each round used a different set of article URLs. The first pass used the rules frozen before labeling that round. Errors in A, B and C informed later revisions, so the final column for those rounds measures regression coverage. D was scored after the last rule and dictionary changes.

| Round | Articles | Pairs | Previous version | First pass | Shipped rules |
|---|---:|---:|---:|---:|---:|
| A · development | 104 | 126 | 58/62 | 58/62 (93.5%) | 62/62 |
| B · development | 162 | 188 | 74/79 | 75/79 (94.9%) | 78/79 |
| C · development | 205 | 260 | 104/115 | 106/115 (92.2%) | 115/115 |
| D · holdout | 189 | 255 | 105/106 | 105/106 (99.1%) | 105/106 |

Across A–C the revised rules caught 255/256 cases, up from 236/256. They also caught 20/20 on the [earlier single-publisher sample](VALIDATION.md), up from 17/20. These are results on known cases. Only D measures the final version on unseen articles.

## How to interpret the result

The unit is one distinct CVE per article URL. A single article can contribute several correlated errors. The same AI assistant that developed the classifier assigned labels from headlines and excerpts before viewing predictions for each round. No independent human reviewed the labels. The test measures how the classifier interprets claims in the text. It cannot verify incidents, estimate feed coverage or guarantee live recall.

1. Use `malware` for a reported association with malicious software, a deployed malicious tool or a ransomware operation. This label takes precedence over `exploited`.
2. Use `exploited` for reported activity, including observed attempts, qualified accounts of past or ongoing exploitation and reports of KEV inclusion. Count a hit only for an exact label match on that CVE.
3. Use `cve` for other mentions, including possible impact, a public demonstration, research contests and unrelated comparisons. Failure to extract a labeled ID counts as an error.

The holdout includes 221 unique CVEs. Of these, 58 occurred in earlier samples. Excluding those identifiers leaves 170 pairs and 51/51 exploitation cases detected. Excluding headlines containing “KEV” or “known exploited” instead leaves 72/73 detected. Both checks use the same holdout. News outlets can cover the same incident, and the publishers and time windows differ from the live feed.

The [missed report](https://securityaffairs.com/181347/intelligence/fbi-russia-linked-group-static-tundra-exploit-old-cisco-flaw-for-espionage.html) named a group and described its actions before identifying the CVE. Eight of the ten false positives were plain mentions, including four from two articles that listed other CVEs alongside the exploited one. The remaining two should have received the malware label. Review multi-CVE stories before escalating an alert.

## Sampling

The final window contained 1,120 feed entries. The sample includes every distinct article–CVE pair identified in a headline or the first 500 characters of its cleaned feed body, after excluding earlier URLs. Round C completed two IDs that would have been misread as shorter IDs at the cutoff. Round D completed any ID crossing the cutoff. The excerpts can omit relevant details later in a story. The production monitor can receive longer inputs.

| Round | The Hacker News Atom cutoff (UTC, exclusive) | Atom entries | Security Affairs and Cyber Security News RSS pages, each |
|---|---|---:|---|
| A | 2024-06-01 | 450 | 50–61 |
| B | 2024-01-01 | 600 | 100–117 |
| C | 2023-08-01 | 600 | 130–159 |
| D | 2023-03-15 | 600 | 200–225 |

For D, [The Hacker News](https://thehackernews.com/feeds/posts/default?alt=atom&max-results=150&published-max=2023-03-15T00:00:00Z&start-index=1) used start indices 1, 151, 301 and 451. [Security Affairs](https://securityaffairs.com/feed?paged=200) and [Cyber Security News](https://cybersecuritynews.com/feed/?paged=200) used ten entries per page. RSS page numbers move as publishers add stories. The manifests contain source URLs, labels, SHA-256 input hashes and each version's prediction. They omit publisher text.

## Replay

From the repository root, recalculate metrics from stored predictions with the first command. To rerun the current classifier, put the original round D XML pages in one directory and use the second command.

```sh
python -X utf8 evaluate.py --saved
python -X utf8 evaluate.py --multisource path/to/xml-directory
python -B -m unittest -b
```

Replay matches URLs and checks the SHA-256 of the UTF-8 title, a null separator and the cleaned excerpt. Missing or changed inputs stop the run. A fresh download may no longer contain the original pages. The offline tests verify saved counts and regression examples without downloading articles.
