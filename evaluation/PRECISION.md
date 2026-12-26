# Exploitation precision and recall

On **224 held-out articles from three publishers**, the monitor correctly classified 100 of 102 exploitation alerts (**98.04% precision**). It caught 100 of 104 reported exploitation cases (**96.15% recall**). Both metrics cleared 95% overall. The [previous version](https://github.com/vigneshkumarkasani/threat-intel-monitor/tree/260c1b9ae4ab58cf5c6c0ca51733e40f4f648b9c) made identical predictions on all 260 article–CVE pairs in this window. The measured gains came from the development sets.

| Source | Articles | Pairs | Correct alerts | False alerts | Misses | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| The Hacker News | 103 | 108 | 54 | 1 | 3 | 98.18% | 94.74% |
| Security Affairs | 74 | 92 | 36 | 0 | 0 | 100.00% | 100.00% |
| Cyber Security News | 47 | 60 | 10 | 1 | 1 | 90.91% | 90.91% |
| **Total** | **224** | **260** | **100** | **2** | **4** | **98.04%** | **96.15%** |

[Comparison and confusion matrix](COMPARISON.md) · [Holdout labels and source links](precision.jsonl) · [Development labels and predictions](precision_development.jsonl)

## What improved

The revised rules use the count in a headline and explicit qualifiers to limit which CVEs inherit a claim. A catalog name alone cannot turn a singular claim into a plural one. The rules also distinguish research demonstrations, forecasts, built-in product features and actor names from reported attacks and malware delivery. A follow-up sentence that explicitly confirms both members of a pair can supply indirect evidence.

The [original sample D](MULTISOURCE.md) exposed ten false positives. Six involved multi-CVE scope. Replaying D after development recovered all 106 exploitation cases and removed all ten false positives. Those articles informed the changes, so this is a regression check.

| Window | Articles | Pairs | Previous precision / recall | First pass | Revised precision / recall |
|---|---:|---:|---:|---:|---:|
| E · development | 190 | 241 | 97.67% / 96.92% | 97.67% / 96.92% | 99.24% / 100.00% |
| F · development | 194 | 241 | 98.08% / 92.73% | 98.06% / 91.82% | 100.00% / 99.09% |
| G · holdout | 224 | 260 | 98.04% / 96.15% | 98.04% / 96.15% | 98.04% / 96.15% |

The first revision reached 97.84% precision and 94.58% recall across E and F. One regression came from treating a group name as evidence of a deployed payload. After revising the rules, false positives fell from five to one and misses from twelve to one compared with the previous version on E and F combined. The classifier and malware dictionary were frozen before labeling G. No G errors informed the published rules.

## Where the holdout failed

- **Two false positives.** One [Ghost CMS article](https://thehackernews.com/2026/05/ghost-cms-cve-2026-26980-exploited-to.html) described malicious script delivery, which gets the malware label. The [Microsoft 365 article](https://cybersecuritynews.com/microsoft-365-apps-rce-vulnerability-exploit/) described a possible attack in the excerpt despite a stronger headline.
- **Four misses.** The classifier missed a [qualified report of attempted exploitation](https://thehackernews.com/2026/05/pan-os-rce-exploit-under-active-use.html), [reported use for message recovery](https://thehackernews.com/2026/04/apple-patches-ios-flaw-that-stored.html) and [a campaign described across sentences](https://cybersecuritynews.com/laravel-livewire-app-exploiting-rce-flaw/). It assigned a [malware claim about another product](https://thehackernews.com/2026/03/cisa-warns-of-zimbra-sharepoint-flaw.html) to the wrong CVE.

## How the sample was built

Each window used 600 Atom entries from The Hacker News and 300 RSS entries each from Security Affairs and Cyber Security News. The sample included each distinct CVE in the headline or first 500 characters of the cleaned feed body, completing IDs across the cutoff. Earlier article URLs were excluded. A repeated CVE in the same story counts once. Repeated topics and several CVEs in one story can produce correlated errors.

| Window | The Hacker News published before midnight UTC | RSS pages per publisher |
|---|---|---|
| E | 2022-11-01 | 245–274 |
| F | 2022-06-15 | 300–329 |
| G | 2026-06-01 | 350–379 |

The same AI assistant developed the classifier and assigned labels before seeing each window's predictions. No independent analyst adjudicated the labels. The [classification rules](MULTISOURCE.md#how-to-interpret-the-result) score reported attempts and qualified accounts of past activity as `exploited`. An explicit malware association takes precedence. Disclosures, demonstrations and possible impact alone count as `cve`. A missed ID is an error. Precision divides correct exploitation labels by all predicted exploitation labels. Recall divides them by all expected exploitation labels.

G contains 233 distinct CVEs. Restricting it to 150 pairs with IDs absent from earlier evaluations yields 38 correct alerts, two false positives and one miss (95.00% precision, 97.44% recall). Excluding headlines containing “KEV” or “known exploited” instead gives 61 correct alerts, two false positives and four misses (96.83% precision, 93.85% recall). The headline mix matters. The benchmark measures excerpt classification, with no claim about full-feed coverage, actual incident verification or future production performance.

## Replay

Recalculate the published table offline from stored predictions, rerun the classifier on the original window G XML, or run the regression suite from the repository root.

```sh
python -X utf8 evaluate.py --saved --sample precision
python -X utf8 evaluate.py --multisource path/to/window-g --sample precision
python -B -m unittest -b
```

The second command expects the original 64 XML pages together in one directory. [The Hacker News](https://thehackernews.com/feeds/posts/default?alt=atom&max-results=150&published-max=2026-06-01T00:00:00Z&start-index=1) used start indices 1, 151, 301 and 451. [Security Affairs](https://securityaffairs.com/feed?paged=350) and [Cyber Security News](https://cybersecuritynews.com/feed/?paged=350) used ten entries per page. The manifest stores links and a SHA-256 fingerprint of the UTF-8 title, a null separator and the excerpt. The repository omits third-party article text. RSS page numbers move over time, so a new download can fail the input checks. Replay stops on any missing or changed input and retains the saved baseline for comparison.
