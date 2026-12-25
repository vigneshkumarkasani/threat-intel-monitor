# Threat Intel Monitor

[![Monitor workflow](https://github.com/vigneshkumarkasani/threat-intel-monitor/actions/workflows/monitor.yml/badge.svg)](https://github.com/vigneshkumarkasani/threat-intel-monitor/actions/workflows/monitor.yml)

[Seven-day feed (JSON)](https://raw.githubusercontent.com/vigneshkumarkasani/threat-intel-monitor/dashboard-data/feed.json) · [Source configuration](sources.json) · [Local preview](#local-preview) · [Deployment](#deployment)

A Python monitor for tracking how the evidence around a CVE changes. It reads public advisories and threat reports, flags possible malware links and exploitation reports, and sends Telegram alerts with links back to the source.

I built it around one question I ask during daily triage. **Which vulnerabilities need another look since my last review?**

| Output | What you get |
| --- | --- |
| **Telegram alerts** | Individual CVE cards with an update timeline, plus grouped vendor notices when enabled |
| **Daily digest** | Watchlist matches first, then other findings with source counts and links, due at 09:00 IST (03:30 UTC) |
| **Dashboard feed** | Seven days of trends, leading sources and malware mentions, plus up to 150 recent items |

## What an alert looks like

The monitor’s card renderer produced this example using fictional data in `all` mode. With the default settings, this advisory would go to the digest.

```text
🆕 VENDOR ADVISORY · 🟧 HIGH
━━━━━━━━━━━━━━━━━━
Example Vendor releases a security update for Example Server

CVE-2099-0001
📊 CVSS 8.1 (High) · EPSS 2.4% · not in KEV

📰 Example Vendor
🕒 15 Jan 2026, 9:30 AM IST
```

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

**Classification.** The [classifier](monitor.py) checks the headline and up to two sentences on either side of a CVE mention within the same paragraph. It filters some denials and hypothetical statements and checks [known malware names](malware_names.txt). Social posts that only announce a CVE are skipped.

**Notification priority.** For a previously alerted CVE, the monitor compares the new finding with the highest category it remembers. Higher numbers can trigger another notification. They do not measure confidence in a claim.

| Priority | Label | What triggered it |
| --- | --- | --- |
| 1 | `cve` | A CVE mention without a stronger matching signal |
| 2 | `exploited` | Language suggesting exploitation in the wild |
| 3 | `malware` | A malware term or family name near a CVE or in the headline |
| 4 | `kev` | A new entry detected in the CISA KEV catalog |

Standalone malware stories remain available to the dashboard. Telegram delivery for those stories is optional.

**Enrichment.** NVD supplies vulnerability descriptions and CVSS severity. FIRST EPSS provides an exploitation probability estimate. Neither score establishes that exploitation has occurred.

> [!IMPORTANT]
> Review the linked source before attributing activity to a malware family or reporting confirmed exploitation. Headline matches apply to every CVE in an article, so a report covering several vulnerabilities can produce a false association. The digest also uses source type as a shortcut for confirmation. A missing score or failed KEV lookup can leave a card incomplete.

## Local preview

Use Python 3 with internet access. The script uses only the standard library. From the repository root, copy the three input files into a new directory so the preview has its own alert history. Leave both Telegram environment variables unset.

**PowerShell**

```powershell
New-Item -ItemType Directory -Path monitor-preview
Copy-Item monitor.py, sources.json, malware_names.txt -Destination monitor-preview
python -X utf8 monitor-preview/monitor.py
```

**macOS and Linux**

```sh
mkdir monitor-preview
cp monitor.py sources.json malware_names.txt monitor-preview/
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

### Operating limits

- **Coverage.** Up to ten feeds download concurrently. Individual feed failures are logged. Check the final feed count in the [run logs](https://github.com/vigneshkumarkasani/threat-intel-monitor/actions) because a successful run can still have missing sources.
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
| `grouping.min_alerts_per_vendor` | `3` | Group eligible plain CVEs outside the watchlist by vendor. Set to `0` to disable. |
| `watchlist.mute_other_new_cves` | `false` | Deliver non-watchlist plain CVE notices silently when enabled. |
| `malware_news.alerts` | `false` | Include standalone malware stories in instant alerts and the digest when enabled. |

With the default filter, non-watchlist plain CVEs appear in the digest, where vendor grouping still applies. Set the instant mode to `all` to receive those groups on Telegram during the day. Groups include up to 15 CVEs per message. Ambiguous vendor matches stay separate.

## Offline tests

Run `python -B -X utf8 -m unittest -v` from the repository root. The [tests](test_monitor.py) use simulated findings and Telegram responses, including delivery retries across runs. They do not send alerts or change the live state.
