# ZeroWatch Telegram notifications

[Dashboard](https://vigneshkumarkasani.github.io/ZeroWatch/) · [Delivery runs](https://github.com/vigneshkumarkasani/threat-intel-monitor/actions/workflows/zerowatch.yml) · [Backup checks](https://github.com/vigneshkumarkasani/threat-intel-monitor/actions/workflows/zerowatch-backup.yml)

## Use a dedicated bot

1. Use [BotFather](https://t.me/BotFather) and send `/newbot`. Follow [Telegram's guide](https://core.telegram.org/bots/tutorial). Keep the token private.
2. Press **Start** in a private chat with the new bot, or add it to the existing group or channel with permission to post.
3. Open [Actions secrets](https://github.com/vigneshkumarkasani/threat-intel-monitor/settings/secrets/actions). If the destination changes, add `ZEROWATCH_CHAT_ID` first. Add `ZEROWATCH_BOT_TOKEN` last. The new token takes precedence on the next check. Without it, the existing monitor bot and chat remain in use. The main monitor keeps its own bot.
4. Manually run **ZeroWatch Telegram alerts** on main to verify access and process real changes. **ZeroWatch Telegram preview** is separate and sends one labeled test when deliberately triggered by the owner.

## Private product rules

Set the optional Actions secret `ZEROWATCH_WATCHLIST` to up to 100 comma-separated or newline-separated phrases. Examples include Chrome, Ivanti, or an exact CVE ID. The bell menu on the dashboard can copy the browser's terms and saved IDs. Saving them in GitHub is a separate step. Each match uses case-insensitive substring search over product, vendor, title and CVE fields.

These rules add alerts for newly listed KEVs and new or revised publisher notices. They never mute zero-days, patch follow-ups or known ransomware use. The initial snapshot is marked seen. The workflow uses one chat per installation. Changing bots keeps the same delivery history.

## What gets sent

- A new verified zero-day generates one message with the affected product, available CVSS and EPSS scores, evidence, patch status, action and links. A new record with a patch date gets a combined message.
- The first patch date recorded after an unknown date triggers a follow-up. Date corrections are silent. A missing date means the date is unknown. A patch release alone cannot confirm installation.
- The first CISA KEV **Known** ransomware flag is announced once. If it coincides with a new listing or patch, the bot includes it in the same message.
- The first successful check after 09:00 India time sends a briefing with changes since the previous briefing. The first day is a silent baseline. A new listing that already has a patch counts as a listing.
- The scheduled checks run at 24 and 54 minutes past the UTC hour. The separate backup also triggers a check after it finishes. GitHub scheduling and deployment delays can affect timing.

## Data and recovery

The backup listens for completed runs of the existing monitor on main. It ignores untrusted triggers and never executes code or artifacts from a triggering run. It compares both public timestamps, copies newer primary releases or refreshes from a pinned ZeroWatch revision when the newest snapshot is around 30 minutes old. Only public data is pushed to [zerowatch-live](https://github.com/vigneshkumarkasani/threat-intel-monitor/tree/zerowatch-live). Update the pinned revision when changing parsers or evidence. The backup cannot repair a platform-wide Actions outage.

The independent `zerowatch-state` branch contains `delivered.json` and `activity.json`. These track public CVE IDs, patch dates, bulletin fingerprints and digest counters. Bot credentials, chat IDs and watch terms stay out of these files. Each accepted message is checkpointed before another send. An interruption between Telegram acceptance and the push can cause a repeat. A missing delivery ledger, stale core snapshot or unexpected drop in coverage stops delivery. Keep the baseline intact.

Run `python -I -B -m unittest discover -b -s zerowatch` for offline checks. Tests use synthetic data and never contact the chat.
