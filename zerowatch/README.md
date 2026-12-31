# ZeroWatch Telegram notifications

[ZeroWatch](https://vigneshkumarkasani.github.io/ZeroWatch/) refreshes at 17 and 47 minutes past each UTC hour. The [alert workflow](../.github/workflows/zerowatch.yml) checks its published snapshot at 24 and 54 minutes past, allowing time for deployment. GitHub can delay scheduled runs. If a deployment arrives later, the next successful check picks it up.

The bot uses this repository's existing `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` secrets. It reads only the Project Zero section of the public snapshot. It does not use the main monitor's state, browser watchlists or keywords.

- A new Project Zero CVE generates a single message with the product, patch date when known and a link to the record. The listing date may be much later than the incident.
- A previously missing patch date generates one follow-up when first recorded. A new CVE with a patch date already present gets both details in one message.
- A missing patch date means the date is unknown. A patch release does not establish that anyone has installed it.
- Other vendor notices, CISA additions, date corrections, and score changes do not produce ZeroWatch Telegram messages.

The independent `zerowatch-state` branch stores only CVE IDs and the first known patch dates in `delivered.json`. The initial snapshot was marked seen silently. No chat details or tokens are stored there. Each accepted message is recorded before the next send. An interrupted run after Telegram accepts a message but before the state push completes could repeat that message.

Run `python -I -m unittest discover -b -s zerowatch` for offline tests. Manual and code-push runs verify bot and chat access through read-only Telegram calls before checking for genuine changes. Avoid resetting the ledger. Missing or empty state stops delivery to prevent replay.
