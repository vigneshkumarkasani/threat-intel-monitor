# Historical classification validation

These results describe [version 2ec28a5](https://github.com/vigneshkumarkasani/threat-intel-monitor/tree/2ec28a59615a63388db878d79e9d544c6659bd40). See the [three-publisher evaluation](MULTISOURCE.md) for the revised classifier.

**73 of 76 report–CVE pairs correct (96.1%) · 96.2% macro F1**

The previous [classifier](https://github.com/vigneshkumarkasani/threat-intel-monitor/tree/ad5a1690db52e88ac748588421105694db7ec8be) got 70 of those 76 pairs right (92.1% accuracy, 92.6% macro F1). The change corrected four previous errors and introduced one new error. Three exploitation reports still went to the plain-CVE category.

| Class | Pairs | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Plain mention | 46 | 93.9% | 100.0% | 96.8% |
| Exploitation reported | 20 | 100.0% | 85.0% | 91.9% |
| Malware association | 10 | 100.0% | 100.0% | 100.0% |

[Confusion matrix](REPLAY.md) · [Source links, labels, predictions and input fingerprints](holdout.jsonl)

## What was measured

The final classifier was frozen before reviewing the last archive. The sample uses the first 500 entries in The Hacker News Atom feed before October 1, 2024 UTC, in feed order. Of these, 72 entries from June through September contained a CVE identifier in the headline or excerpt. Every distinct report–CVE pair was included. Repetition within one story counts once. The 428 articles without a CVE were outside this task.

The reviewer was the same AI assistant that developed the rules. It assigned labels from each article's headline and excerpt before running either version on the final set. There was no independent human adjudication. The test measures how well the classifier interprets reported claims. It cannot verify whether incidents happened or measure collection coverage, confidence calibration or end-to-end Telegram delivery.

- **Malware** takes precedence when a report links the specified CVE to malware or a ransomware operation.
- **Exploited** includes observed attempts and reported or suspected past exploitation. An attack need not have succeeded.
- **CVE** covers disclosure, possible impact, code availability or other references without a reported attack or malware link.

No final article URL appeared in development. Of 71 unique CVEs, five also appeared in earlier samples. Excluding all six pairs involving those identifiers gives 68/70 correct (97.1% accuracy, 97.4% macro F1). At the article level, all labels were correct for 69 of 72 articles.

## Where it failed

| Article | Missed evidence |
| --- | --- |
| [Progress WhatsUp Gold](https://thehackernews.com/2024/09/progress-whatsup-gold-exploited-just.html) | A report of likely use after a public demonstration |
| [SonicWall](https://thehackernews.com/2024/09/sonicwall-urges-users-to-patch-critical.html) | Cautious language describing possible past activity. The previous classifier caught this case. |
| [WinRAR](https://thehackernews.com/2024/09/hacktivists-exploits-winrar.html) | An indirect account of how an actor used the flaw |

Two previous false positives described zero-days without evidence of use. The revised classifier also recovered both CVEs listed after a shared advisory. The single publisher, repeated writing style and ten malware cases limit generalization. Recheck on fresh, independently labeled material before relying on these numbers across feeds.

## Development history

Each row below was used to develop or revise the rules. None is part of the held-out score. The first pass is the candidate tested when that sample was introduced. The last column is an in-sample regression check.

| Sample | Original | First pass | Final rules |
| --- | ---: | ---: | ---: |
| 36 synthetic examples | 28/36 | 36/36 | 36/36 |
| 36 saved reports from 12 sources | 39/41 | 33/41 | 41/41 |
| 500-entry archive ending Oct 1, 2025, 80 eligible stories | 85/97 | 86/97 | 97/97 |
| 500-entry archive ending Apr 1, 2025, 87 eligible stories | 83/96 | 85/96 | 95/96 |

The two earlier archive checks fell below 90% before revisions. Their errors guided changes to how the classifier handles shared headlines, comparison references and vulnerability lists. The last evaluation used a different, older window from the same publisher. Future changes informed by its misses should use a new test window.

## Replay the historical sample

Download the four historical Atom pages from The Hacker News and save them unchanged as XML. The last page provides the final 50 entries of the 500-entry window. The manifest identifies the scored articles by URL and SHA-256 of the parsed title, a null separator and the body encoded as UTF-8. The repository stores no article bodies.

[Page 1](https://thehackernews.com/feeds/posts/default?alt=atom&max-results=150&published-max=2024-10-01T00:00:00Z&start-index=1) · [Page 2](https://thehackernews.com/feeds/posts/default?alt=atom&max-results=150&published-max=2024-10-01T00:00:00Z&start-index=151) · [Page 3](https://thehackernews.com/feeds/posts/default?alt=atom&max-results=150&published-max=2024-10-01T00:00:00Z&start-index=301) · [Page 4](https://thehackernews.com/feeds/posts/default?alt=atom&max-results=150&published-max=2024-10-01T00:00:00Z&start-index=451)

From the repository root, run the following command with the saved paths.

```sh
python -X utf8 evaluate.py --archive page1.xml page2.xml page3.xml page4.xml
```

If an article changes or disappears, replay stops and identifies the affected case. The saved [results](REPLAY.md) remain available. The offline test suite verifies the report against stored predictions without contacting the publisher.
