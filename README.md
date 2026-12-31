# Threat Intel Monitor

[![Monitor workflow](https://github.com/vigneshkumarkasani/threat-intel-monitor/actions/workflows/monitor.yml/badge.svg)](https://github.com/vigneshkumarkasani/threat-intel-monitor/actions/workflows/monitor.yml)

[Seven-day feed (JSON)](https://raw.githubusercontent.com/vigneshkumarkasani/threat-intel-monitor/dashboard-data/feed.json) · [Confidence scoring](#confidence-scoring) · [Validation report](evaluation/PRECISION.md) · [Local preview](#local-preview) · [Deployment](#deployment)

A Python monitor for tracking how the evidence around a CVE changes. It reads public advisories and threat reports, flags possible malware links and exploitation reports, and sends Telegram alerts with links back to the source.

I built it around one question I ask during daily triage. **Which vulnerabilities need another look since my last review?**

| Output | What you get |
| --- | --- |
| **Telegram alerts** | Individual CVE cards with an update timeline, plus grouped vendor notices when enabled |
| **Daily digest** | Watchlist matches first, then other findings with source counts and links, due at 09:00 IST (03:30 UTC) |
| **Dashboard feed** | Seven days of trends, leading sources and malware mentions, plus up to 150 recent items |

## Review workspace

[Open the monitor](https://vigneshkumarkasani.github.io/threat-intel-monitor/) · [Early warnings](https://vigneshkumarkasani.github.io/threat-intel-monitor/#warnings) · [Source leaderboard](https://vigneshkumarkasani.github.io/threat-intel-monitor/#sources) · [Campaign atlas](https://vigneshkumarkasani.github.io/threat-intel-monitor/#campaigns) · [Weekly briefing](https://vigneshkumarkasani.github.io/threat-intel-monitor/#weekly)

- **Since review** starts with the last 12 hours. Select **Mark reviewed** to save the current feed timestamp on this browser. Choose 8 hours, one day or seven days to look back. The review list keeps up to 1,200 recent CVE and category combinations.
- **Early warnings** separates exploitation reports without KEV confirmation, corroborated reports, KEV listings and unavailable catalog checks. Corroboration requires direct wording from two publishers with different link hosts and headlines. Syndicated reports can share an original source. Click a CVE to see times and links.
- **Source leaderboard** ranks by distinct CVEs reported before their KEV listing day, breaking ties by median hours and availability. Expand a row for examples and the number of successful checks. Use the sorter to compare availability, distinct reports or repeat counts.
- **Campaigns** connects 11 cited historical records to named groups, malware, sectors, reported regions and [MITRE ATT&CK](https://attack.mitre.org/) techniques with defensive checks. Filter, follow a named actor or open a source. Recent text matches are shown separately. A shared software name cannot establish attribution. Subject regions are approximate. Additional profiles and sources live in [campaigns.json](campaigns.json). Land outlines are derived from the public-domain [Natural Earth 1:110m map](https://github.com/nvkelso/natural-earth-vector/blob/master/geojson/ne_110m_land.geojson).
- **My inventory** accepts one product per line, optionally with a version. For example, enter `npm:axios | 1.2.3` or `Chrome | 125`. Product matches are leads for review. Exact GitHub package names support simple numeric comparisons with comma-separated bounds from the [GitHub advisory API](https://docs.github.com/en/rest/security-advisories/global-advisories). Complex releases or missing ranges require verification. Missing matches do not establish safety. Inventory, follows and the review timestamp stay in local browser storage.
- **Weekly report** updates on every run. Download [the current Markdown briefing](https://raw.githubusercontent.com/vigneshkumarkasani/threat-intel-monitor/dashboard-data/weekly.md) or use **Print / PDF**. The first run each Monday UTC retains a dated edition. The newest four editions remain available in the selector.

### Interpreting the leaderboard

The monitor retains up to 12,000 exploitation and KEV observations from the past 30 days. The first release starts with the previous seven days of findings. Check counts begin at deployment. Daily availability buckets include non-skipped checks. Repeat counts measure extra articles from a publisher for a CVE during the window. Social posts are grouped by their search feed.

KEV gives a calendar date. Only claims observed on an earlier UTC date qualify for early credit. The reported hours measure the gap from the monitor's first observation of a publisher's report to the first local detection of the KEV entry. Polling delays affect both. This metric cannot date an attack or identify the first publisher globally.

**Reviewed precision** is correct exploitation labels divided by all predicted exploitation labels in the [archived evaluation](evaluation/PRECISION.md). Only active publishers represented in the reviewed sample get a number. This measures classifier behavior on that sample. Missing KEV entries remain unverified. They are never counted as incorrect merely because they have no KEV listing.

## Telegram commands

Send `/help` to the configured bot. Commands run on the next scheduled check, usually within about five minutes on this deployment. The workflow uses [Telegram getUpdates](https://core.telegram.org/bots/api#getupdates). Use one poller and leave webhooks disabled for that bot. It never removes a webhook.

| Command | Result |
| --- | --- |
| `/cve CVE-YYYY-NNNN` | Look up recent evidence and open a direct dashboard link |
| `/watch Chrome`, `/unwatch Chrome`, `/list` | Manage up to 25 private terms and receive a summary of new matches |
| `/brief`, `/weekly` | View weekly counts and the report link |
| `/sources` | View measured leads and the full leaderboard |
| `/actor APT41` | Look up documented campaigns |

A private chat accepts only the configured user. For a group, set the optional Actions secret `TELEGRAM_ADMIN_ID` to the authorized sender's numeric ID. Group replies are visible to the group. Channels do not accept commands. The bot ignores forwarded, unauthorized and hour-old requests. Direct command replies and subscription matches are best effort. Ordinary CVE delivery continues through the existing retry queue.

The polling cursor and private terms are stored as an authenticated [Fernet](https://cryptography.io/en/latest/fernet/) ciphertext in bot memory. The key depends on the bot token and chat. Changing either requires clearing the old `private_commands` field before re-enrolling. Avoid personal identifiers or secrets in commands. Private terms remain separate from the repository's public watchlist. Regular queued alert text is still part of the public state.

## What an alert looks like

A fictional escalation after a previously reported CVE enters KEV might read as follows.

```text
🔴 Threat escalation · CISA KEV
CVE-2099-0001
Example Vendor · Example Server
Example Server security update

CVSS 9.1 (Critical) · EPSS 12.4% · in KEV ✅
Confidence · Exploitation · Low → Confirmed 100/100 · CISA KEV lists this CVE
Reporting sources · 2 · Distinct direct reports · 2
Source · CISA KEV

Recommended action
Apply the vendor update and review affected installations.

Timeline · IST
15 Jan 09:30 · Exploitation reported
16 Jan 16:10 · Added to KEV
```

An increase in claim confidence or the first qualifying corroboration can update a card without changing its category. The monitor records this after Telegram accepts the change. Direct cards link to the dashboard and NVD. Package fixes appear when supplied by the advisory.

If another outlet repeats the advisory, the monitor normally suppresses the duplicate. A later report of exploitation updates the original card and adds a dated timeline entry. A new addition to CISA’s Known Exploited Vulnerabilities (KEV) catalog gets a **fresh notification** with the required action and federal due date when available.

The monitor remembers an individual card for 14 days after successful delivery or update. If the card was deleted, expired, sent before edit tracking was enabled or part of a shared vendor message, the next escalation starts a new card. Temporary edit failures stay in the retry queue.

## How it works

```mermaid
flowchart LR
    A["Feeds and advisories"] --> B["Extract CVEs and classify mentions"]
    B --> D["Group and deduplicate"]
    C["CISA KEV changes"] --> D
    D --> E["Enrich with NVD and EPSS"]
    E --> F["Telegram alerts and digest"]
    E --> G["Dashboard JSON"]
```

**Collection.** The checked-in [source list](sources.json) contains 33 feeds across research, news, vendor advisories, government bulletins and Mastodon. The monitor separately checks CISA KEV and high- and critical-severity entries in the GitHub Advisory Database. Bluesky and X are optional.

**Classification.** The [classifier](monitor.py) looks for reported activity near each CVE. It separates contrasting clauses, limits evidence transfer between CVEs and handles lists introduced by a shared advisory. A short follow-up referring to the same flaw or its payload can contribute evidence. A zero-day label or published exploit alone does not establish an attack. Social posts that only announce a CVE are skipped.

**Notification priority.** For a previously alerted CVE, the monitor compares the new finding with the highest category it remembers. Higher numbers can trigger another notification. They do not measure confidence in a claim.

| Priority | Label | What triggered it |
| --- | --- | --- |
| 1 | `cve` | A CVE mention without a stronger matching signal |
| 2 | `exploited` | Language suggesting exploitation in the wild |
| 3 | `malware` | A malware term or family name near a CVE or in the headline |
| 4 | `kev` | A new entry detected in the CISA KEV catalog |

Standalone malware stories remain available to the dashboard. Telegram delivery for those stories is optional.

When a social post has no title, the monitor builds a preview of about 140 characters. It finishes any CVE number that crosses the cutoff so a partial number cannot generate an extra alert.

**Enrichment.** NVD supplies vulnerability descriptions and CVSS severity. FIRST EPSS provides an exploitation probability estimate. Neither score establishes that exploitation has occurred.

## Confidence scoring

Each exploitation report and possible malware association carries an evidence score, a level and a short reason in Telegram, the digest and the dashboard JSON. For example, a research article mentioning one CVE and an explicit exploitation cue in the same sentence gets **High · 70/100**. Those are evidence points. They do not imply a 70% chance that the claim is true.

| Evidence | Points |
| --- | ---: |
| Government or vendor source | 50 |
| Research source | 40 |
| News source | 30 |
| Social or unknown source | 10 |
| Claim-specific cue in a sentence with just one distinct CVE | +30 |
| CISA KEV evidence for exploitation | 100 total |

The monitor uses one source category per finding. Denials, hypothetical language and weak cues such as “zero-day” alone receive no sentence bonus. Older findings without sentence evidence get base points only. **Low** is below 50, **Moderate** is 50–69 and **High** starts at 70. **Confirmed** is reserved for KEV evidence of exploitation. KEV membership cannot verify a malware association.

The digest keeps the highest score for each claim per CVE. Repeated stories do not add points. Scores can break ties within an alert category. They do not change the alert threshold or independently trigger another Telegram notification. CVSS and EPSS are separate. In [feed.json](https://raw.githubusercontent.com/vigneshkumarkasani/threat-intel-monitor/dashboard-data/feed.json), each item's `confidence` contains `claim`, `level`, `score` and `reason`, or is `null` when no supported claim is present.

> [!IMPORTANT]
> Check the source before attributing activity. A shared headline or nearby sentence can associate the wrong CVE with a claim. A failed KEV lookup can leave a card incomplete.

## Classification accuracy

The monitor reached **98.04% precision and 96.15% recall** for reported exploitation on a [held-out sample from three publishers](evaluation/PRECISION.md). Across 224 articles, it flagged 102 article–CVE pairs. Of those, 100 were correct. It missed four of the 104 exploitation cases. Across all three labels it classified 254 of 260 pairs correctly (97.7%).

The [previous version](https://github.com/vigneshkumarkasani/threat-intel-monitor/tree/260c1b9ae4ab58cf5c6c0ca51733e40f4f648b9c) made the same predictions on the holdout. On the [earlier 255-pair sample](evaluation/MULTISOURCE.md) used to improve the rules, false exploitation labels fell from ten to zero. The new rules narrow shared claims in multi-CVE reports and separate demonstrations and forecasts from reported incidents.

An AI reviewer labeled headlines and feed excerpts. Performance varied by source, with both metrics at 90.91% for Cyber Security News. See the [publisher breakdown, confusion matrix and errors](evaluation/COMPARISON.md) before applying the figures to another feed.

Run `python -X utf8 evaluate.py --saved --sample precision` to recalculate the comparison from saved predictions. [Replay instructions](evaluation/PRECISION.md#replay) cover reclassification from original XML. Run `python -X utf8 evaluate.py` for the [synthetic benchmark](evaluation/RESULTS.md). [Classification checks](.github/workflows/evaluation.yml) verify saved results and test the rules.

The [36 synthetic cases](evaluation/cases.jsonl) target three labels and include negations, multi-CVE reports and ambiguous headlines. They test classification behavior. They cannot establish accuracy on production traffic, overall feed coverage or the calibration of the confidence weights.

### Measure a reviewed feed sample

1. Save a fixed copy of the [dashboard JSON](https://raw.githubusercontent.com/vigneshkumarkasani/threat-intel-monitor/dashboard-data/feed.json) as `sample.json` outside the repository. Keep the file unchanged.
2. Run `python -X utf8 evaluate.py --snapshot ../sample.json --export ../review.jsonl` from the repository root. The review file omits predicted labels and confidence values.
3. Read the source linked in each row. Fill in `expected` for the specified CVE only. Use `malware` for an explicit malware link, otherwise `exploited` for reported real-world exploitation or attempts, otherwise `cve` for a plain mention. Use `skip` for insufficient evidence or inaccessible sources. Keep every row, including skipped rows.
4. Run `python -X utf8 evaluate.py --snapshot ../sample.json --labels ../review.jsonl`. The report compares your labels with the original stored predictions and counts exclusions. A mismatched snapshot, duplicate ID or blank label fails validation.

The dashboard caps the sample at 150 recent entries and deduplicates by CVE and category. Only the three text labels are eligible. A dashboard review cannot measure articles the monitor never collected or CVEs it missed entirely. To test missed CVE mentions, use `--cases` with independently labeled article text in the benchmark format. Set `cve` explicitly for each real target. Synthetic rows default to `CVE-2099-1001`.

## Local preview

Use Python 3 with internet access. The script uses only the standard library. From the repository root, copy the runtime files into a new directory so the preview has its own alert history. Leave both Telegram environment variables unset.

**PowerShell**

```powershell
New-Item -ItemType Directory -Path monitor-preview
Copy-Item monitor.py, intelligence.py, bot_commands.py, campaigns.json, sources.json, malware_names.txt -Destination monitor-preview
python -X utf8 monitor-preview/monitor.py
```

**macOS and Linux**

```sh
mkdir monitor-preview
cp monitor.py intelligence.py bot_commands.py campaigns.json sources.json malware_names.txt monitor-preview/
python3 -X utf8 monitor-preview/monitor.py
```

The first run records the existing KEV catalog and feed backlogs and prints a startup summary. Repeat the **Python command** to check for new items. Without Telegram credentials, the monitor prints messages but still makes network requests and writes local state. Keep the preview directory out of commits.

## Deployment

1. Use your own repository with Actions enabled. Review the [active workflow](.github/workflows/monitor.yml) and allow it to write repository contents for the two output branches below.
2. For a fresh installation, start with an empty JSON object (`{}`) in `seen.json` before the first run. An existing state file can carry over another deployment’s alert history.
3. Add the required values under **Settings → Secrets and variables → Actions**. Start a chat with your Telegram bot before testing delivery.
4. Open **Actions → Threat Intel Monitor → Run workflow**. Check the run log for the number of feeds read and confirm that the startup message arrives. On a later run, select **Send the daily digest now** to preview the digest.

| Actions secret | Purpose |
| --- | --- |
| `TELEGRAM_BOT_TOKEN` | Bot token issued by [BotFather](https://t.me/BotFather) |
| `TELEGRAM_CHAT_ID` | Destination chat for alerts and digests |
| `NVD_API_KEY` | Optional [NVD key](https://nvd.nist.gov/developers/request-an-api-key) for enrichment |
| `BLUESKY_HANDLE` and `BLUESKY_APP_PASSWORD` | Optional Bluesky search |
| `X_BEARER_TOKEN` | Optional X search, subject to API access and usage charges |

GitHub Actions supplies `GITHUB_TOKEN` for the workflow. Keep bot credentials and API keys in secrets, outside the source files.

### Schedule and storage

The [workflow](.github/workflows/monitor.yml) schedules checks at minutes **07, 27 and 47** of each hour. This deployment also uses an external scheduler to dispatch runs roughly every five minutes. A fork inherits the 20-minute schedule only. The digest runs on the first eligible check at or after 09:00 IST.

| Branch | File | Contents |
| --- | --- | --- |
| `bot-memory` | `seen.json` | Seen links, findings, enrichment cache, alert history, Telegram message IDs, timelines and pending messages |
| `dashboard-data` | [`feed.json`](https://github.com/vigneshkumarkasani/threat-intel-monitor/blob/dashboard-data/feed.json) | Rolling dashboard export with totals, daily counts and recent findings |

Each branch holds a replacement snapshot. **In a public repository, both branches are public**, including queued message text and source links. Use a private deployment for sensitive monitoring.

### Source health

The Actions summary and warnings identify failed sources even when other feeds succeed. The daily digest flags sources with three or more consecutive failed checks. A successful check clears the warning. Skipped checks, such as a Bluesky search between polling intervals, leave the previous result in place.

The dashboard's `source_findings` object counts the last seven days of findings for every checked source, including zero for a source that works but is quiet. Its `source_health` object records the latest attempt for each checked RSS or Atom feed, CISA KEV, the GitHub Advisory Database and enabled social searches. Each entry includes `last_checked`, `last_success`, `failures` and `error`. Times are UTC. Errors contain only the failure type or HTTP status. A feed with no usable links counts as a failed check. If the KEV catalog is unavailable, items with a CVE have `in_kev: null` and Telegram shows “KEV unavailable”.

### Operating limits

- **Coverage.** Up to ten feeds download concurrently. A successful read establishes that a source responded with usable data. It cannot establish that the publisher has posted every advisory.
- **Enrichment.** The monitor keeps the 500 most recent NVD lookups by timestamp across restarts. It attempts a refresh when a cached record is at least three days old.
- **Delivery.** Each run caps instant alerts at 30 before an overflow notice. Failed messages remain eligible for retry for up to 12 hours.
- **Retention.** Findings are kept for seven days, alert history for 14 days and article links for up to 45 days, capped at 60,000 links.
- **Dashboard counts.** The export keeps the latest item per CVE and category, or per link and category for stories without a CVE. Daily totals count findings, so they can exceed the number of displayed items.

## Customization

Edit `feeds` in [sources.json](sources.json) to change coverage. Give each feed a unique, stable name and set its type and URL. The first successful read establishes a baseline. Update [malware_names.txt](malware_names.txt) to change name matching.

### Alert preferences

Edit these values in [sources.json](sources.json). A plain CVE is a mention without a stronger matching signal. The plain-CVE filter never suppresses a new KEV entry, exploitation report or malware-linked CVE.

| Setting | Current default | Behavior |
| --- | --- | --- |
| `watchlist.terms` | Product and vendor names | Case-insensitive phrase matching across titles, summaries, NVD descriptions and KEV details. Matches get a watchlist tag and appear first in the digest. |
| `alerts.new_cve_instant` | `watchlist_critical` | Require both a watchlist match and the CVSS threshold. Use `all` for every plain CVE or `none` for digest only. |
| `alerts.critical_cvss` | `9.0` | Inclusive threshold in `watchlist_critical` mode. Plain CVEs without an available score go to the digest. |
| `alerts.digest_social_sources` | `["Bluesky @exploitpulse.bsky.social"]` | Send exploitation claims supported solely by listed social accounts to the digest. Use exact source names, ignoring case, or `[]` to disable. |
| `grouping.min_alerts_per_vendor` | `3` | Group eligible plain CVEs outside the watchlist by vendor. Set to `0` to disable. |
| `watchlist.mute_other_new_cves` | `false` | Deliver non-watchlist plain CVE notices silently when enabled. |
| `malware_news.alerts` | `false` | Include standalone malware stories in instant alerts and the digest when enabled. |

With the default filter, non-watchlist plain CVEs appear in the digest, where vendor grouping still applies. Set the instant mode to `all` to receive those groups on Telegram during the day. Groups include up to 15 CVEs per message. Ambiguous vendor matches stay separate.

The social filter preserves immediate alerts for watchlist matches, known KEV entries, malware links and exploitation reports from other sources. A deferred report stays on the dashboard and leaves the CVE eligible for a later instant alert if another source reports exploitation.

## Offline tests

Install `cryptography` for the command tests. The ordinary feed reader uses the Python standard library. Actions installs the encryption dependency when needed. If unavailable, only command polling is disabled. Use `python check_dashboard.py feed.json` with Playwright and Chrome for a local sample, or `python check_dashboard.py --live` for read-only Pages smoke checks.


Run `python -B -X utf8 -m unittest -b -v` from the repository root. The [monitor tests](test_monitor.py) and [evaluation tests](test_evaluation.py) use simulated findings and Telegram responses. They do not send alerts or change live state.
