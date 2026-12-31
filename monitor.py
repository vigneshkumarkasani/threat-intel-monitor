"""
Threat Intel Monitor
====================
Watches news sites, research blogs, vendor advisories, CISA and social media
for new CVEs and malware, and reports them on Telegram within minutes:

  * INSTANT ALERTS (every run, every 5 minutes on GitHub Actions)
      🔴 a CVE newly added to CISA's Known Exploited Vulnerabilities catalog
      🦠 a CVE linked to malware or a named malware family
      🛑 / ⚠️ a CVE reported as exploited (by a vendor, or in news/research)
      🆕 new CVEs selected by alerts.new_cve_instant
      🧬 standalone malware articles if malware_news.alerts is enabled
      💥 a public exploit, PoC, Metasploit module or Nuclei template for a CVE
    A CVE is alerted again only when its news gets more serious
    (new CVE -> exploited -> malware -> KEV), so one story copied by ten
    sites sends one alert. Selected social accounts can be digest-only for
    exploitation claims outside the watchlist and KEV.
  * DAILY DIGEST (once a day, at DIGEST_TIME_IST)
      everything from the last 24 hours, grouped by CVE, with CVSS, EPSS,
      KEV status, named malware and how many sources reported it

Sources live in sources.json and malware names in malware_names.txt.
What has already been seen is remembered in seen.json.

Settings come from environment variables (GitHub "secrets"):
  TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID   required to send messages
  NVD_API_KEY                            optional, faster CVSS lookups (free)
  BLUESKY_HANDLE, BLUESKY_APP_PASSWORD   optional, turns on Bluesky search (free)
  X_BEARER_TOKEN                         optional, turns on X/Twitter search (paid)
  FORCE_DIGEST                           "true" sends the digest right now
Without the Telegram settings the script runs in DRY-RUN mode and prints
the messages instead of sending them.

Uses only Python's standard library: nothing to install.
"""

import hmac
import intelligence as intel
import bot_commands
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Settings you might want to change
# ---------------------------------------------------------------------------

DIGEST_TIME_IST = "09:00"        # when the daily digest is sent (India time)
MAX_INSTANT_ALERTS_PER_RUN = 30  # stops a flood of messages on a busy day
MAX_DIGEST_LOOKUPS = 40          # most CVEs to look up in NVD per digest
FINDINGS_KEPT_DAYS = 7           # how long findings are kept for the digest
ALERT_REPEAT_DAYS = 14           # don't re-alert the same CVE for the same reason
NEARBY_SENTENCES = 2             # how far from a CVE mention to look for malware words
FEED_TIMEOUT = 15                # seconds to wait on one feed before giving up on it
FEED_WORKERS = 10                # feeds downloaded at the same time
LINK_MEMORY_DAYS = 45            # how long article links are remembered (stops old stories coming back)
NVD_BUDGET_ALERTS = 90           # seconds allowed for NVD lookups before instant alerts go out
NVD_BUDGET_DIGEST = 120          # seconds allowed for NVD lookups for the digest
OUTBOX_MAX_HOURS = 12            # undelivered messages are retried for this long
SOCIAL_CUTOFF_MINUTES = 7        # skip optional sources if a run is already this slow
BACKUP_EVERY_HOURS = 20          # how often seen.json is backed up to the repo

# Words that mean "this is about malware or an attack campaign".
MALWARE_WORDS = [
    "malware", "ransomware", "botnet", "backdoor", "backdoors", "trojan",
    "stealer", "infostealer", "loader", "dropper", "cryptominer", "crypto miner",
    "coinminer", "cryptojacking", "webshell", "webshells", "web shell",
    "web shells", "rootkit", "bootkit", "spyware", "wiper", "rat",
    "implant", "implants", "command-and-control", "c2 server", "malicious software",
    "web-shell", "info-stealer", "ransomware gang", "botnets", "trojans",
    "cryptocurrency miner", "cryptocurrency miners", "cryptominers", "keylogger",
    "crypto miner", "crypto miners",
    "malicious payloads", "exploit kit", "exploit kits", "poisoned dependency",
    "malicious extensions", "trojanized packages", "malicious game modes", "embedded malicious code",
    "remote access trojan", "remote access trojans",
]

# Phrases that mean "attackers are already using this bug". Includes the
# wording vendors use in their own advisories.
EXPLOIT_WORDS = [
    "actively exploited", "exploited in the wild", "in-the-wild exploitation",
    "under attack", "under exploitation",
    "under active attack", "exploitation attempts", "active exploitation",
    "being exploited", "exploited in attacks", "exploited as a zero-day",
    "mass exploitation", "observed exploitation", "exploitation observed",
    "aware of exploitation", "aware of attempted exploitation",
    "aware of successful exploitation", "aware of limited exploitation",
    "aware of active exploitation",                         # Cisco, Palo Alto
    "reported to be exploited", "has been exploited",       # Fortinet
    "known exploited", "added to kev", "kev catalog",
    "exploitation detected", "confirmed exploitation", "exploitation targeting",
    "exploitation in the wild", "exploitation activity", "exploitation campaign",
    "exploited by attackers", "exploited by hackers", "exploited by threat actors",
    "active attacks", "ongoing exploitation", "attempts to exploit", "exploit attempts",
    "exploited as", "exploited since", "attacks exploiting", "under active exploitation",
    "exploited vulnerabilities", "active exploits", "actively exploited vulnerabilities",
    "attempting to exploit", "attempting to take advantage of", "exploitation attempts detected",
    "zero-day exploitation", "exploitation has begun", "targeted by attackers",
    "zero-day attacks", "likely exploited", "exploited in cyberattacks",
    "actively abusing", "exploitation has been observed", "used in the wild",
    "actively targeted in attacks", "used in attacks", "exploitation is underway",
    "exploitation underway", "being exploited in attacks", "targeted in the wild",
    "exploited on a limited basis", "reports of exploitation", "exploitation was observed",
    "exploitation has been detected", "exploitation has been reported",
    "observed exploiting", "exploitation efforts", "ongoing attacks", "exploited by",
    "weaponized in the wild", "attacks in the wild", "attacks targeting",
    "actively exploiting", "exploitation in attacks", "targeted in attacks",
]

HERE = Path(__file__).parent
STATE_FILE = HERE / "seen.json"
SOURCES_FILE = HERE / "sources.json"
MALWARE_FILE = HERE / "malware_names.txt"

IST = timezone(timedelta(hours=5, minutes=30))
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
USER_AGENT = "Mozilla/5.0 (compatible; ThreatIntelMonitor/2.0; +https://github.com)"
KIND_RANK = {"cve": 0, "exploited": 1, "malware": 2, "kev": 3}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def now_utc():
    return datetime.now(timezone.utc)


def log(message):
    print(f"[{now_utc():%Y-%m-%d %H:%M:%S} UTC] {message}", flush=True)


def fetch(url, timeout=30, data=None, headers=None):
    """Download a URL and return the raw bytes."""
    request = urllib.request.Request(url, data=data,
                                     headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def phrase_regex(phrases, case_sensitive=False):
    """One regex that matches any phrase as whole words (longest first)."""
    escaped = sorted((re.escape(p) for p in phrases if p), key=len, reverse=True)
    if not escaped:
        return re.compile(r"(?!x)x")  # matches nothing
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.compile(r"(?<![\w-])(" + "|".join(escaped) + r")(?![\w-])", flags)


def load_malware_names():
    if not MALWARE_FILE.exists():
        return []
    names = []
    for line in MALWARE_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            names.append(line)
    return names


MALWARE_RE = phrase_regex(MALWARE_WORDS)
EXPLOIT_RE = phrase_regex(EXPLOIT_WORDS)
MALWARE_NAMES = load_malware_names()
MALWARE_NAME_RE = phrase_regex(MALWARE_NAMES)
CANONICAL_NAME = {n.lower(): n for n in MALWARE_NAMES}


def strip_html(text):
    """HTML to plain text, keeping paragraph breaks as blank lines."""
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", text or "")
    text = re.sub(r"(?i)<\s*(br|/?p|/li|/?h\d|/?div|/?ul|/?ol|/?table|/tr|/blockquote)\b[^>]*>", "\n\n", text)
    text = html.unescape(re.sub(r"<[^>]+>", " ", text))
    paragraphs = (re.sub(r"\s+", " ", p).strip() for p in re.split(r"\n\s*\n", text))
    return "\n\n".join(p for p in paragraphs if p)


def sentences(paragraph):
    return [s for s in re.split(r"(?<=[.!?])\s+", paragraph) if s]


def esc(text):
    return html.escape(str(text or ""), quote=False)


def nvd_link(cve_id):
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}"


def cve_link(cve_id):
    return f'<a href="{nvd_link(cve_id)}">{cve_id}</a>'


def parse_time(value):
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Saved state (seen.json)
# ---------------------------------------------------------------------------

def load_state():
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            log("seen.json was unreadable, starting fresh")
    return {}


def link_memory(state):
    """Article links seen so far, as {link: date first seen}. Older saves kept a plain list."""
    mem = state.get("articles")
    if isinstance(mem, list):
        today = now_utc().date().isoformat()
        mem = {link: today for link in mem}
    elif not isinstance(mem, dict):
        mem = {}
    state["articles"] = mem
    return mem


def save_state(state):
    cutoff_findings = now_utc() - timedelta(days=FINDINGS_KEPT_DAYS)
    cutoff_alerts = now_utc() - timedelta(days=ALERT_REPEAT_DAYS)
    oldest = (now_utc() - timedelta(days=LINK_MEMORY_DAYS)).date().isoformat()
    links = {k: v for k, v in link_memory(state).items() if v >= oldest}
    if len(links) > 60000:  # safety cap; keeps the newest
        links = dict(sorted(links.items(), key=lambda kv: kv[1])[-60000:])
    state["articles"] = links
    state["findings"] = [f for f in state.get("findings", [])
                         if (parse_time(f.get("time")) or now_utc()) > cutoff_findings]
    active_ids={r.get("cve") for r in state["findings"]}
    state["package_advisories"]={k:v for k,v in state.get("package_advisories",{}).items() if k in active_ids}
    state["alerted"] = {k: v for k, v in state.get("alerted", {}).items()
                        if (parse_time(v) or now_utc()) > cutoff_alerts}
    state["cards"] = {c: card for c, card in state.get("cards", {}).items()
                      if (parse_time(card.get("time")) or now_utc()) > cutoff_alerts}
    # JSON sorts keys by CVE on disk. Use the UTC lookup timestamps for eviction.
    cache = state.get("nvd_cache", {})
    if len(cache) > 500:
        cache = dict(sorted(cache.items(), key=lambda item: item[1].get("time") or "")[-500:])
    state["nvd_cache"] = cache
    state["last_run"] = now_utc().isoformat(timespec="seconds")
    STATE_FILE.write_text(json.dumps(state, indent=1, sort_keys=True), encoding="utf-8")


# ---------------------------------------------------------------------------
# Source health. Keep exception text and request URLs out of public state.
# ---------------------------------------------------------------------------

def record_health(state, name, error=None):
    row = state.setdefault("source_health", {}).setdefault(name, {})
    row.setdefault("last_success", None)
    row["last_checked"] = now_utc().isoformat(timespec="seconds")
    intel.check_sample(state,name,row["last_checked"],error is None)
    if error is None:
        row.update(last_success=row["last_checked"], failures=0, error=None)
        return
    reason = f"HTTP {error.code}" if isinstance(error, urllib.error.HTTPError) else type(error).__name__
    row.update(error=reason, failures=row.get("failures", 0) + 1)
    log(f"{name}: {reason} ({row['failures']} consecutive failures)")


def run_source(state, name, check, *args):
    """A skipped check returns None. A successful check may find zero new items."""
    try:
        result = check(state, *args)
    except Exception as err:
        record_health(state, name, err)
        return None
    if result is not None:
        record_health(state, name)
    return result


def report_health(state, reached, total):
    rows = state.get("source_health", {})
    lines = ["## Threat Intel Monitor", f"{reached}/{total} RSS and Atom feeds read.", ""]
    failures = [name for name, row in rows.items() if row["failures"]]
    for name in sorted(failures):
        row = rows[name]
        last = row.get("last_success") or "no successful check recorded"
        line = f"{name} ({row['error']}) — {row['failures']} consecutive failures. Last success {last}."
        lines.append("- " + line)
        if os.getenv("GITHUB_ACTIONS") == "true":
            safe = line.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            print(f"::warning title=Source unavailable::{safe}", flush=True)
    if not failures:
        lines.append("No source failures recorded.")
    summary = os.getenv("GITHUB_STEP_SUMMARY")
    if summary:
        try:
            with open(summary, "a", encoding="utf-8") as out:
                print("\n".join(lines), file=out)
        except OSError:
            log("Could not write the Actions summary")


# ---------------------------------------------------------------------------
# Source 1: CISA KEV
# ---------------------------------------------------------------------------

def check_kev(state, kev_url, run_id):
    """Record new KEV entries as findings. Returns the full KEV lookup table."""
    data = json.loads(fetch(kev_url, timeout=60))
    entries = data.get("vulnerabilities", [])
    log(f"KEV catalog has {len(entries)} entries")
    kev = {e["cveID"].upper(): e for e in entries if e.get("cveID")}
    if not kev:
        raise ValueError("Empty KEV catalog")

    first_run = "kev" not in state
    seen = set(state.get("kev", []))
    state["kev"] = sorted(seen | set(kev))
    if first_run:
        log("KEV: first run, saved the current list without alerting")
        return kev

    new_ids = sorted((c for c in kev if c not in seen), key=lambda c: kev[c].get("dateAdded", ""))
    for cve in new_ids:
        e = kev[cve]
        state["findings"].append({
            "cve": cve, "kind": "kev", "source": "CISA KEV", "source_type": "government",
            "title": e.get("vulnerabilityName", ""),
            "link": nvd_link(cve), "malware": [], "terms": [],
            "ransomware": e.get("knownRansomwareCampaignUse", "Unknown").lower() == "known",
            "summary": e.get("shortDescription", "")[:500],
            "time": now_utc().isoformat(timespec="seconds"), "run": run_id,
        })
    log(f"KEV: {len(new_ids)} new entries")
    return kev


# ---------------------------------------------------------------------------
# Source 2: news, research, vendor and government feeds
# ---------------------------------------------------------------------------

def _items_from_tree(root):
    atom = "{http://www.w3.org/2005/Atom}"
    content_ns = "{http://purl.org/rss/1.0/modules/content/}encoded"
    items = []
    for item in root.iter("item"):                                   # RSS 2.0
        body = item.findtext(content_ns) or item.findtext("description") or ""
        items.append(((item.findtext("title") or "").strip(),
                      (item.findtext("link") or item.findtext("guid") or "").strip(), body))
    for entry in root.iter(f"{atom}entry"):                          # Atom
        link = ""
        for link_el in entry.findall(f"{atom}link"):
            if link_el.get("rel", "alternate") == "alternate":
                link = link_el.get("href", "").strip()
                break
        body = entry.findtext(f"{atom}content") or entry.findtext(f"{atom}summary") or ""
        items.append(((entry.findtext(f"{atom}title") or "").strip(), link, body))
    return items


def _tag_text(block, *tags):
    """Text of the first of these tags in a chunk of feed text (handles CDATA)."""
    for tag in tags:
        m = re.search(rf"<{tag}(?:\s[^>]*)?>(.*?)</{tag}>", block, re.S | re.I)
        if m:
            value = m.group(1).strip()
            cdata = re.fullmatch(r"<!\[CDATA\[(.*)\]\]>", value, re.S)
            return cdata.group(1) if cdata else html.unescape(value)
    return ""


def _items_by_pattern(text):
    """Last resort for badly broken feeds: pull items out with simple patterns."""
    items = []
    for block in re.findall(r"<item[\s>].*?</item>", text, re.S | re.I):
        items.append((_tag_text(block, "title").strip(),
                      _tag_text(block, "link", "guid").strip(),
                      _tag_text(block, "content:encoded", "description")))
    for block in re.findall(r"<entry[\s>].*?</entry>", text, re.S | re.I):
        link = re.search(r'<link[^>]*href="([^"]+)"', block)
        items.append((_tag_text(block, "title").strip(), link.group(1) if link else "",
                      _tag_text(block, "content", "summary")))
    return items


def parse_feed(raw):
    """
    Return [(title, link, text)] from an RSS or Atom feed, using full content when given.
    Many real feeds contain small mistakes (a stray "&", control characters), so if the
    strict reader refuses a feed it is cleaned up, and failing that read item by item.
    """
    text = raw.decode("utf-8", errors="replace").lstrip("\ufeff \r\n\t")
    head = text[:600].lower()
    if ("<html" in head or "<!doctype html" in head) and "<rss" not in head and "<feed" not in head:
        raise ValueError("got a web page instead of a feed (the site may be blocking automated readers)")
    try:
        return _items_from_tree(ET.fromstring(raw))
    except ET.ParseError:
        pass
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
    cleaned = re.sub(r"&(?!(?:[a-zA-Z][a-zA-Z0-9]*|#[0-9]+|#x[0-9a-fA-F]+);)", "&amp;", cleaned)
    cleaned = re.sub(r"^<\?xml[^>]*\?>", "", cleaned)  # str input can't carry an encoding declaration
    try:
        return _items_from_tree(ET.fromstring(cleaned))
    except ET.ParseError:
        pass
    items = _items_by_pattern(text)
    if not items:
        raise ValueError("feed could not be read, even item by item")
    return items


# "No evidence it was exploited in the wild", "not in the KEV catalog" ...
NEGATION_RE = re.compile(
    r"\bno (known |public |active |confirmed )?(evidence|sign|signs|indication|indications|reports?|"
    r"exploitation|attacks?|knowledge|information)\b"
    r"|\bnot (yet |been |currently |known |aware|listed|seen|observed|exploited|included|in (the )?(cisa|kev))"
    r"|\b(has|have|had|is|are|was|were)n't\b|\b(has|have|is|are|was|were) not\b"
    r"|\bnever (been )?(exploited|seen|observed)\b|\bunaware\b|\bwithout (any )?evidence\b"
    r"|\bno (?:in[- ]the[- ]wild |successful |active |observed |ongoing )+exploitation\b"
    r"|\b(?:denies|denied|ruled out|no indication of|yet to see|no active attacks)\b"
    r"|\bbefore (?:it |the flaw |this issue )?(?:could|can|might) "
    r"|\b(?:did not|didn't|does not|doesn't|cannot|can't)\s+(?:observe|detect|confirm|find|exploit|use|take advantage)"
    r"|\b(?:no|without)\s+(?:any\s+)?(?:independent\s+)?(?:proof|confirmation|indicators?)\s+of\b"
    r"|\bunexploited\b", re.IGNORECASE)
# "could let an attacker install malware" describes impact, not a real campaign.
HYPOTHETICAL_RE = re.compile(
    r"\b(could|may|might|would|potentially|possible|possibly|can be (?:used|exploited)|allow(s|ing)? "
    r"(an )?(attacker|attackers|threat actors?) to|if exploited|"
    r"(?:if|before|unless|lets?|allows?|enables?|allowing|enabling) (?:an? )?"
    r"(?:attackers?|hackers?|threat actors?)|(?:vulnerable|susceptible) to attacks)\b", re.IGNORECASE)

OBSERVED_USE = re.compile(
    r"\b(?:attackers?|hackers?|intruders?|adversaries|(?:threat |malicious )?actors?|cybercriminals?|"
    r"criminals?|operators?|groups?)\s+(?:(?:are|have|were|actively|already|now|observed|been)\s+){0,4}"
    r"(?:us(?:e|es|ed|ing)|exploit(?:s|ed|ing)?|leverag(?:e|es|ed|ing)|abus(?:e|es|ed|ing))\b"
    r"|\b(?:was|were|is|are|being|actively|already|reportedly|has been|have been)\s+exploited\b"
    r"|\b(?:exploitation began|exploitation (?:has )?started|exploited (?:by|before|during|since))\b"
    r"|\b(?:flaws?|bugs?|vulnerabilit(?:y|ies)|zero[- ]days?|0-days?|CVE-\d{4}-\d{4,7})\s+"
    r"(?:now\s+)?exploited\b|\bexploited\s+(?:zero[- ]day|in attacks|before disclosure)\b"
    r"|\b(?:linked|tied) to (?:a |an )?(?:(?:highly|sophisticated|targeted|recent|ongoing) )*attacks?\b"
    r"|\b(?:behind|used in|exploited in|exploited during|targeted in)\b.{0,48}\b(?:attacks?|breaches|intrusions|campaigns)\b"
    r"|\b(?:weaponized|exploiting)\b.{0,65}\b(?:attacks?|campaigns?|zero-days?|CVE-)"
    r"|\b(?:observed|detected|reported|confirmed|suspected of) (?:limited |targeted )?exploitation\b"
    r"|\b(?:attacks?|campaigns?) (?:targeting|leveraging|using|abusing) (?:CVE-|the flaw|this vulnerability)"
    r"|\b(?:exploiting|exploited) (?:a |an |the )?(?:critical |high-severity )?(?:flaw|vulnerability|CVE-)"
    r"|\b(?:added|adds)\b.{0,95}\b(?:CISA['’]s )?KEV\b", re.I)
# A qualified observation of past or ongoing activity is different from a
# forecast. Keep it indirect, even if the report names a CVE in this sentence.
PAST_REPORT = re.compile(
    r"\b(?:may|might|could) have (?:already )?(?:(?:been )?(?:actively )?exploited|"
    r"come under (?:active |limited )?(?:attack|exploitation)|seen (?:active )?exploitation)\b"
    r"|\b(?:may|might) be (?:under (?:limited,? |targeted |active )*exploitation|"
    r"(?:actively )?being exploited)\b"
    r"|\b(?:actors?|attackers?|hackers?|intruders?|groups?) (?:are |were |have |have been )?"
    r"(?:likely|reportedly|apparently|believed to be) (?:already )?"
    r"(?:exploit(?:ed|ing)|us(?:ed|ing)|leverag(?:ed|ing)|abus(?:ed|ing))\b", re.I)
INCIDENT_USE = re.compile(
    r"\b(?:is|are|was|were) (?:actively |reportedly )?exploiting\b"
    r"|\b(?:operation|campaign|intrusion) (?:abused|exploited|leveraged) (?:a |an |the |CVE-)"
    r"|\bexploited (?:a |an |the )?(?:recent |critical |new )?[\w.-]+ "
    r"(?:zero-day|flaw|vulnerability) (?:in|during|to|for)\b"
    r"|\bexploited\b.{0,95}\bin (?:a |the )?(?:supply chain|targeted|recent) attack\b"
    r"|\b(?:exploits? of|attempts? against) CVE-\d{4}-\d{4,7}\b.{0,60}\b(?:observed|detected)\b"
    r"|\b(?:hacktivists?|actors?|attackers?|hackers?|intruders?|adversaries|criminals?|groups?)\s+"
    r"(?:(?:have|has|were|are|reportedly|actively|already|previously|now|also)\s+){0,3}"
    r"(?:took advantage of|taken advantage of|taking advantage of|weaponized|weaponizing|"
    r"capitalized on|exploits?|exploited|exploiting|abused)\b"
    r"|\bexploited (?:just |only |within |less than |mere )*(?:\d+ )?"
    r"(?:minutes?|hours?|days?|weeks?|months?) (?:of|after|following)\b"
    r"|\b(?:evidence|signs?|reports?|indications?) of (?:ongoing |limited |targeted |active )*"
    r"(?:exploitation|attacks in the wild)\b"
    r"|\b(?:used|exploited|abused|leveraged) (?:as part of |in |during |to launch )"
    r"(?:(?:a|an|the|recent|ongoing|targeted|real-world|sophisticated|cyber|widespread) ){0,4}"
    r"(?:attacks?|campaigns?|intrusions?|breaches)\b"
    r"|\b(?:observed|seen|caught|spotted|detected|found|started|began|continue|continuing) "
    r"(?:actively )?(?:exploiting|abusing|targeting)\b"
    r"|\b(?:scanning for|scanning|probing|targeting) and (?:actively )?exploiting\b"
    r"|\b(?:exploitation|exploiting) (?:has )?(?:already )?(?:started|begun|continued|surged)\b"
    r"|\b(?:exploited|weaponized) CVE-\d{4}-\d{4,7}\b"
    r"|\b(?:linked|tied) to (?:the )?exploitation of\b"
    r"|\b(?:attempted|tried|trying|began|started) to exploit\b"
    r"|\b(?:affected|hit|compromised|targeted) by (?:a |an )?(?:supply[- ]chain |cyber)?attack\b"
    r"|\b(?:leverages?|leveraged|weaponiz(?:ed|ing)|exploits?) CVE-\d{4}-\d{4,7} "
    r"(?:in (?:operation|attacks?|campaigns?)|for (?:targeted )?espionage)\b"
    r"|\b(?:actors?|hackers?|attackers?) (?:were |are |have been )?(?:actively )?"
    r"(?:targeting|weaponize|weaponizing) (?:critical |public |unpatched )*(?:flaws?|vulnerabilities|exploit)\b"
    r"|\b(?:already |actively )?(?:being )?used by (?:attackers|hackers|threat actors)\b"
    r"|\b(?:attempts? to exploit|exploitation attempts?) (?:were |have been )?(?:observed|recorded|detected)\b", re.I)
PROBING = re.compile(r"\b(?:fresh|observed|detected|reported|ongoing|recent) exploitation probes\b", re.I)
COLLECTIVE = re.compile(r"\b(?:flaws|vulnerabilities|bugs|zero-days|issues|bypasses|"
                        r"weaknesses|CVEs|both CVE-)\b", re.I)
JOINT_IDS = re.compile(r"\bCVE-\d{4}-\d{4,7}\s*(?:,\s*)?(?:and|&)\s*CVE-\d{4}-\d{4,7}\b", re.I)
MALWARE_CONTEXT = re.compile(
    r"\bmalware (?:scanners?|protection|detection|removal|analysis|research|prevention|filtering)\b"
    r"|\b(?:vulnerable|susceptible|exposed) to (?:potential |possible )?(?:malware|ransomware) attacks?\b"
    r"|\b(?:dynamic|boot|system|library|class) loader\b|\banti[- ](?:malware|ransomware)\b"
    r"|\b(?:static credentials?|default credentials?) backdoor\b"
    r"|\b(?:in|within) loader in\b"
    r"|\b(?:malware|ransomware) (?:use|involvement) (?:as |is )?unknown\b", re.I)
ACTOR_HISTORY = re.compile(
    r", (?:which|who) (?:is |are )?known for [^,]{1,100}, (?:(?:has|have) )?in the past\b", re.I)
NEW_SUBJECT = re.compile(r"\b(?:a|the) new (?:flaw|vulnerability|bug|issue)\b", re.I)
CHAINED = re.compile(r"\b(?:used|exploited|chained|combined) (?:alongside|with|in tandem with) CVE-", re.I)
CONTINUATION = re.compile(r"^(?:the|this) (?:activity|campaign|attack|intrusion|incident|operation)\b", re.I)
JOINT_REFERENCE = re.compile(r"\b(?:behind (?:this|the) (?:wave|campaign|attack)|"
                             r"(?:these|both|the two) (?:flaws|vulnerabilities|bugs))\b", re.I)
ROUNDUP = re.compile(r"\b(roundup|digest|weekly|recap|newsletter)\b", re.I)
IMPLANTED_CODE = re.compile(
    r"\bmalicious code (?:was |has been |had been )?(?:inserted|planted|embedded|injected) "
    r"(?:into|in) (?:the |a |an )?(?:open.source |software )?(?:library|package|installer|update|release)\b",
    re.I)
COMPARISON = re.compile(r"\b(?:variant of|alongside|similar to|shares similarities with|"
                        r"unrelated to|compared (?:with|to))\b", re.I)
OTHER_SUBJECT = re.compile(r"\b(?:a similar (?:flaw|bug|issue)|(?:one|an) other (?:flaw|issue|bug)|"
                           r"(?:an|the) unrelated (?:flaw|issue|bug))\b", re.I)
LIST_LEAD = re.compile(r"\b(?:listed (?:below|here)|as follows|list of (?:the )?(?:flaws|vulnerabilities|issues|bugs))\b", re.I)
SUBSET = re.compile(r"\b(?:only one|one of|including one|one that|one (?:was|is|has)|"
                    r"some of|at least one|one reportedly)\b", re.I)
IMPACT = re.compile(r"\b(?:allows?|allowing|enabling|enables?|lets?|risk of|possibility of|"
                    r"exposes? .{1,60} to)\b", re.I)
BUILT_IN = re.compile(r"\b(?:built-in|hardcoded|hard-coded|embedded|hidden) backdoor\b|"
                      r"\bbackdoor (?:in|flaw|vulnerability)\b", re.I)
PAYLOAD = re.compile(r"\b(?:deployed|installed|delivered|distributed|payloads?|dropped)\b", re.I)
TOPIC_CHANGE = re.compile(r"^(?:related(?: news| articles?)?|also read|read more|"
                          r"unrelated|separately|meanwhile|in other news|a separate)\b", re.I)
REFERENCE = re.compile(r"\b(?:that|the|this) (?:same )?(?:flaw|vulnerability|bug|issue|CVE)\b", re.I)
IDENTIFICATION = re.compile(
    r"\b(?:tracked|identified|catalogued|cataloged|designated|assigned|indexed|known) "
    r"(?:as |under |the (?:identifier|CVE identifier) )?CVE-\d{4}-\d{4,7}\b"
    r"|\b(?:flaw|bug|vulnerability|issue) \(\s*CVE-\d{4}-\d{4,7}\b"
    r"|^(?:the |this )?(?:security )?(?:flaw|issue|bug|vulnerability)\b", re.I)
CLAUSE_BREAK = re.compile(r";\s+|,\s+(?:whereas|while|but|however|in contrast)\s+", re.I)
DEMO = re.compile(r"\b(?:at|during|in) (?:a |the )?(?:recent |annual )?(?:pwn2own|hacking (?:contest|competition)|"
                  r"(?:controlled )?(?:lab|test environment|demonstration))\b", re.I)
FORECAST = re.compile(r"\b(?:expects?|anticipates?|predicts?|prepares? for|risk of|potential for) "
                      r".{0,45}\b(?:exploitation|attacks?|exploit attempts?)\b"
                      r"|\b(?:an? )?attacker (?:using|with) .{1,65}\b(?:could|might|may|can)\b", re.I)
CATALOG_NAME = re.compile(r"\bknown exploited vulnerabilities(?:\s*\(KEV\))?(?: catalog)?\b", re.I)
COUNTED = re.compile(r"\b(two|three|four|five|six|seven|eight|nine|ten|[1-9]\d?)\s+"
                     r"(?:[\w-]+\s+){0,4}(?:flaws|bugs|issues|vulnerabilities|zero-days|CVEs)\b", re.I)
COUNT_WORDS = "zero one two three four five six seven eight nine ten".split()
PAIR_REFERENCE = re.compile(r"^both (?:flaws |vulnerabilities |bugs |issues )?(?:are|have|were|had)\b", re.I)
CHAIN_REFERENCE = re.compile(r"\b(?:the|this) (?:exploit |attack )?chain (?:combines|includes|uses|links) two\b", re.I)
AFFILIATION = re.compile(r"\b(?:affiliated (?:with|to)|working with|partnered with)\b.{0,90}\bransomware\b", re.I)


def claim_ids(text, ids):
    """Limit a claim about one member of a list to the ID named in that clause."""
    if len(ids) > 1:
        qualifier = SUBSET.search(text)
        if qualifier:
            named = {c.upper() for c in CVE_PATTERN.findall(text[qualifier.end():])}
            return named & ids if len(named) == 1 else set()
    return ids


def shared_headline(title, subjects):
    """A catalog name or a count smaller than the list cannot cover all IDs."""
    subject = CATALOG_NAME.sub("", title)
    if not COLLECTIVE.search(subject) or SUBSET.search(subject):
        return False
    match = COUNTED.search(subject)
    if not match:
        return True
    count = match[1].lower()
    return len(subjects) <= (int(count) if count.isdigit() else COUNT_WORDS.index(count))


def sentence_signals(sentence):
    """Return (generic malware words, exploitation phrases, named families) for one sentence."""
    if NEGATION_RE.search(sentence):
        return set(), set(), set()
    if (DEMO.search(sentence) or FORECAST.search(sentence)) and not re.search(
            r"\b(?:in the wild|active exploitation|actively exploited|ongoing attacks)\b", sentence, re.I):
        return set(), set(), set()
    if PAST_REPORT.search(sentence):
        # Preserve an explicitly described payload preceding a conditional impact.
        observed = re.split(r"\b(?:may|could|might)\b", sentence, maxsplit=1, flags=re.I)[0]
        malware = {m.lower() for m in MALWARE_RE.findall(MALWARE_CONTEXT.sub(" ", observed))}
        return malware, {"reported possible past exploitation"}, set()
    if ACTOR_HISTORY.search(sentence) and not CVE_PATTERN.search(sentence):
        return set(), set(), set()
    # Preserve an observation made before a separate statement of possible impact.
    modal = HYPOTHETICAL_RE.search(sentence)
    if modal:
        sentence = sentence[:modal.start()]
        if not (OBSERVED_USE.search(sentence) or INCIDENT_USE.search(sentence) or EXPLOIT_RE.search(sentence)):
            return set(), set(), set()
    # Product names and risk statements aren't evidence of malware delivery.
    malware_text = MALWARE_CONTEXT.sub(" ", sentence)
    malware = {m.lower() for m in MALWARE_RE.findall(malware_text)}
    if re.search(r"\b(?:deploy|deliver|install|drop)(?:s|ed|ing|ped|ping)? malicious files\b", malware_text, re.I):
        malware.add("malicious files")
    if IMPLANTED_CODE.search(malware_text):
        malware.add("implanted malicious code")
    if re.search(r"\b(?:deploy|install|dropp?)(?:ed|s|ing)?\b.{0,45}\bremote access tool\b", malware_text, re.I):
        malware.add("remote access tool")
    exploit = {m.lower() for m in EXPLOIT_RE.findall(sentence)}
    names = {CANONICAL_NAME.get(m.lower(), m) for m in MALWARE_NAME_RE.findall(sentence)}
    # RomCom can name either the group or its payload.
    if re.search(r"\b(?:(?:group|actor|gang) RomCom|RomCom (?:group|actor|gang))\b", sentence, re.I):
        names.discard("RomCom")
    if AFFILIATION.search(sentence) and not (CVE_PATTERN.search(sentence) or PAYLOAD.search(sentence)):
        malware.clear()
        names.clear()
    if not exploit and (OBSERVED_USE.search(sentence) or INCIDENT_USE.search(sentence)):
        exploit.add("reported use")
    if not exploit and PROBING.search(sentence):
        exploit.add("reported exploitation probes")
    if not exploit and IMPACT.search(sentence):
        return set(), set(), set()
    if BUILT_IN.search(sentence) and not exploit:
        malware.discard("backdoor")
    return malware, exploit, names


def analyse_article(title, body):
    """Attach evidence to CVEs locally, keeping direct and inferred cues distinct."""
    def mentions(text):
        return {c.upper() for c in CVE_PATTERN.findall(text)}

    def clauses(text):
        # Retain the subject when a clause after a contrast contains no CVE.
        for sentence in sentences(text):
            split = CLAUSE_BREAK.split(sentence)
            yield from split if sum(bool(mentions(p)) for p in split) > 1 else [sentence]

    parts = [(n, text, mentions(text), sentence_signals(text))
             for n, para in enumerate(strip_html(body).split("\n\n"))
             for text in clauses(para)]
    title_ids = mentions(title)
    all_ids = title_ids.union(*(ids for _, _, ids, _ in parts))
    # Don't attribute the lead story to IDs cited only for comparison.
    subjects = set(title_ids)
    for _, text, ids, _ in parts:
        if ids and not OTHER_SUBJECT.search(text):
            subjects.update(mentions(COMPARISON.split(text, 1)[0]))
    results = {c: {"malware": set(), "terms": set(), "names": set(), "direct": set()}
               for c in sorted(all_ids)}

    def attach(cve, signals, direct=False):
        generic, claims, names = signals
        r = results[cve]
        r["malware"].update(generic)
        r["terms"].update(claims)
        r["names"].update(names)
        if direct:
            if generic or names:
                r["direct"].add("malware")
            if claims - WEAK_EXPLOIT_CUES:
                r["direct"].add("exploited")

    # A general headline can describe a single subject, not every CVE in a roundup.
    headline = sentence_signals(title)
    if title_ids:
        for clause in clauses(title):
            ids = mentions(clause)
            for cve in claim_ids(clause, ids):
                attach(cve, sentence_signals(clause), len(ids) == 1)
    elif not ROUNDUP.search(title):
        if len(subjects) == 1 or shared_headline(title, subjects):
            for cve in subjects:
                attach(cve, headline)

    # An incident lead can precede an attribution or timeline paragraph.
    # Only transfer the opening claim to an explicitly connected subject.
    if parts and not parts[0][2] and parts[0][3][1] and not ROUNDUP.search(title):
        _, lead, _, cues = parts[0]
        if not any(rule.search(lead) for rule in (SUBSET, TOPIC_CHANGE, OTHER_SUBJECT, COMPARISON)):
            for _, text, ids, _ in parts[1:4]:
                if TOPIC_CHANGE.search(text) or OTHER_SUBJECT.search(text) or SUBSET.search(text):
                    break
                if ids:
                    single = len(all_ids) == 1 and (IDENTIFICATION.search(text)
                                                   or CONTINUATION.search(text) or headline[1])
                    joint = (len(ids) > 1 and ids == all_ids and not COMPARISON.search(text)
                             and (COLLECTIVE.search(lead) or JOINT_REFERENCE.search(text))
                             and (COLLECTIVE.search(text) or JOINT_IDS.search(text)))
                    if single or joint:
                        for cve in ids:
                            attach(cve, cues)
                    break
                if len(all_ids) > 1 and not CONTINUATION.search(text):
                    break

    # A headline may name the sole CVE and leave the payload to the opening text.
    if len(all_ids) == 1 and title_ids:
        for para, text, ids, cues in parts[:2]:
            if para or ids or TOPIC_CHANGE.search(text) or OTHER_SUBJECT.search(text):
                break
            if PAYLOAD.search(text) or cues[1] or re.search(r"\bdeliver(?:s|ing)?\b", text, re.I):
                attach(next(iter(title_ids)), cues)

    for i, (para, sentence, ids, signals) in enumerate(parts):
        if not ids:
            continue
        primary = claim_ids(sentence, mentions(COMPARISON.split(sentence, 1)[0]))
        for cve in primary:
            attach(cve, signals, len(ids) == 1)
        if len(ids) == 2 and ids == all_ids and primary == ids and not COMPARISON.search(sentence):
            if i + 1 < len(parts):
                _, follow, refs, extra = parts[i+1]
                if not refs and PAIR_REFERENCE.search(follow) and not SUBSET.search(follow):
                    for cve in ids:
                        attach(cve, extra)
            if (i <= 2 and CHAIN_REFERENCE.search(sentence) and not title_ids
                    and not SUBSET.search(title) and not ROUNDUP.search(title)):
                for cve in ids:
                    attach(cve, headline)
        # A singular headline can refer to a newly identified flaw while a
        # subsequent sentence mentions an older patch for another issue.
        if (len(all_ids) > 1 and len(ids) == 1 and not title_ids and i <= 2
                and NEW_SUBJECT.search(sentence) and IDENTIFICATION.search(sentence)
                and not any(part[2] for part in parts[:i])
                and not TOPIC_CHANGE.search(sentence) and not SUBSET.search(title)
                and not COLLECTIVE.search(title) and not ROUNDUP.search(title) and headline[1]):
            for cve in primary:
                attach(cve, (set(), headline[1], set()))
        if (len(ids) == 2 and i and CHAINED.search(sentence)
                and not parts[i-1][2] and parts[i-1][0] == para
                and parts[i-1][3][1] and not NEGATION_RE.search(sentence)
                and not HYPOTHETICAL_RE.search(sentence)):
            for cve in ids:
                attach(cve, parts[i-1][3])
        if len(ids) > 1 and i and (COLLECTIVE.search(sentence) or JOINT_IDS.search(sentence)):
            prev_para, lead, prev_ids, prev_signals = parts[i - 1]
            if (not prev_ids and not SUBSET.search(lead) and not SUBSET.search(sentence)
                    and not TOPIC_CHANGE.search(sentence) and not OTHER_SUBJECT.search(sentence)
                    and (prev_para == para or COLLECTIVE.search(lead))):
                for cve in primary:
                    attach(cve, prev_signals)
        # Vendors often put the claim above a line break introducing a list.
        # A claim about only one member cannot be applied to the entire list.
        start = i
        while (start and i - start < 12 and CVE_PATTERN.match(parts[start][1])
               and CVE_PATTERN.match(parts[start-1][1])):
            start -= 1
        if start and LIST_LEAD.search(parts[start-1][1]) and not parts[start-1][2]:
            for _, lead, lead_ids, lead_signals in reversed(parts[max(0, start-3):start]):
                if lead_ids or TOPIC_CHANGE.search(lead) or SUBSET.search(lead):
                    break
                if COLLECTIVE.search(lead) and any(lead_signals):
                    for cve in primary:
                        attach(cve, lead_signals)
                    break
        if len(ids) != 1 or not primary or TOPIC_CHANGE.search(sentence) or OTHER_SUBJECT.search(sentence):
            continue
        cve = next(iter(ids))
        for step in (-1, 1):
            for distance in range(1, NEARBY_SENTENCES + 1):
                j = i + step * distance
                if not 0 <= j < len(parts):
                    break
                other_para, text, other_ids, cues = parts[j]
                if other_ids or TOPIC_CHANGE.search(text) or OTHER_SUBJECT.search(text):
                    break
                if other_para != para:
                    # An RSS lead can describe an incident and put the identifier
                    # in the next paragraph. Don't cross a list or change of subject.
                    if (step == -1 and distance == 1 and len(all_ids) == 1
                            and IDENTIFICATION.search(sentence) and cues[1]):
                        attach(cve, cues)
                    if (step == 1 and distance == 1 and len(all_ids) == 1
                            and REFERENCE.search(text)):
                        attach(cve, cues)
                        if j+1 < len(parts):
                            p, follow, refs, extra = parts[j+1]
                            if (p == other_para and not refs and REFERENCE.search(follow)
                                    and not TOPIC_CHANGE.search(follow) and not OTHER_SUBJECT.search(follow)):
                                attach(cve, extra)
                    break
                # Avoid assigning an intervening sentence to two different subjects.
                if len(all_ids) > 1 and (step < 0 or not REFERENCE.search(text)):
                    break
                attach(cve, cues)
        # A single-CVE account can put observed delivery at the start of the
        # next paragraph. Never carry this inference to another topic.
        if len(all_ids) == 1 and results[cve]["terms"] - WEAK_EXPLOIT_CUES:
            after_payload = False
            for offset, (p, text, other_ids, cues) in enumerate(parts[i+1:i+5], 1):
                if other_ids or TOPIC_CHANGE.search(text) or OTHER_SUBJECT.search(text):
                    break
                if p != para and not (p == para + 1 and offset == 1
                                      and PAYLOAD.search(text) and not ROUNDUP.search(title)):
                    break
                if NEGATION_RE.search(text) or HYPOTHETICAL_RE.search(text):
                    break
                payload = bool(PAYLOAD.search(text))
                if payload or after_payload:
                    generic, _, names = cues
                    attach(cve, (generic, set(), names))
                after_payload = payload
    return results


def classify(r):
    """Which kind of finding a CVE result is: malware > exploited > plain cve."""
    if r["malware"] or r["names"]:
        return "malware"  # a named family counts even without a generic word
    if r["terms"]:
        return "exploited"
    return "cve"


# Evidence points describe support for a claim, not a calibrated probability.
WEAK_EXPLOIT_CUES = {"reported possible past exploitation", "reported exploitation probes", "known exploited",
                     "kev catalog", "added to kev"}
SOURCE_POINTS = {"government": 50, "vendor": 50, "research": 40, "news": 30, "social": 10}


def confidence(finding, kev):
    """Score one claim. Catalog membership cannot verify a malware association."""
    kind = finding["kind"]
    if kind == "kev" or (kind == "exploited" and finding.get("cve") in kev):
        return {"claim": "exploited", "score": 100, "level": "Confirmed",
                "reason": "CISA KEV lists this CVE"}
    if kind not in {"malware", "exploited"}:
        return None
    source = finding.get("source_type", "unknown")
    points = SOURCE_POINTS.get(source, 10)
    if finding.get("direct"):
        points += 30
        cue = "same-sentence cue"
    elif "direct" in finding:
        cue = "indirect or ambiguous cue"
    else:
        cue = "older record without sentence evidence"
    level = "High" if points >= 70 else "Moderate" if points >= 50 else "Low"
    return {"claim": kind, "score": points, "level": level, "reason": f"{source}, {cue}"}


def confidence_text(rating):
    claim = "Malware association" if rating["claim"] == "malware" else "Exploitation"
    return f"{claim} · {rating['level']} {rating['score']}/100 · {rating['reason']}"


# Words in an article -> the malware type shown on the threat profile card
MALWARE_TYPES = {
    "ransomware": ["ransomware"],
    "infostealer": ["infostealer", "info-stealer", "stealer", "credential stealer"],
    "botnet": ["botnet"],
    "RAT": ["remote access trojan", "rat"],
    "backdoor": ["backdoor", "backdoors"],
    "loader": ["loader", "dropper", "downloader"],
    "trojan": ["trojan", "banking trojan"],
    "cryptominer": ["cryptominer", "crypto miner", "coinminer", "cryptojacking", "xmrig"],
    "web shell": ["webshell", "web shell", "webshells", "web shells"],
    "rootkit / bootkit": ["rootkit", "bootkit"],
    "spyware": ["spyware", "stalkerware"],
    "wiper": ["wiper"],
    "worm": ["worm", "self-propagating"],
}
# Words in an article -> how the malware is spread
DELIVERY_METHODS = {
    "phishing": ["phishing", "spear-phishing", "spearphishing", "phishing emails", "malicious emails",
                 "email attachments", "smishing", "vishing"],
    "ClickFix / fake CAPTCHA": ["clickfix", "fake captcha", "filefix"],
    "malvertising": ["malvertising", "malicious ads", "malicious advertisements", "sponsored ads"],
    "SEO poisoning": ["seo poisoning", "search engine poisoning"],
    "supply chain": ["supply chain", "supply-chain"],
    "malicious packages": ["npm", "pypi", "malicious packages", "nuget", "rubygems", "crates.io"],
    "fake / trojanized software": ["fake installer", "fake installers", "trojanized", "cracked software",
                                   "pirated software", "fake updates", "fake update", "fake browser update"],
    "malicious extensions": ["browser extension", "browser extensions", "malicious extension",
                             "malicious extensions", "vs code extension", "vscode extension"],
    "compromised websites": ["compromised websites", "compromised sites", "watering hole", "drive-by"],
    "exploited vulnerabilities": ["exploiting vulnerabilities", "exploits known vulnerabilities",
                                  "exploiting known flaws", "n-day"],
    "USB / removable media": ["usb drive", "usb drives", "removable media"],
}


def labels_found(text, table):
    """Which labels from a word table appear in the text (in the table's order)."""
    found = []
    for label, words in table.items():
        if phrase_regex(words).search(text):
            found.append(label)
    return found


def title_is_malware_news(title):
    """True when a headline is about malware or a named family (used for articles with no CVE)."""
    malware, _, names = sentence_signals(title)
    return bool(malware or names)


def make_summary(title, body, limit=500):
    """The first sentences of an article (skipping a repeat of the headline), up to `limit` characters."""
    text = strip_html(body).replace("\n\n", " ").strip()
    if title and text.lower().startswith(title.lower().rstrip("…")):
        text = text[len(title.rstrip("…")):].lstrip(" .:-–—")
    text = re.sub(r"\s*(The post .{0,200} appeared first on .{0,100}|Read more|Continue reading)\.?\s*$", "", text)
    out = ""
    for sentence in sentences(text):
        if len(out) + len(sentence) + 1 > limit:
            break
        out += (" " if out else "") + sentence
    if not out and text:
        out = text[:limit - 1].rsplit(" ", 1)[0] + "…"
    return out


def record_item(state, source, source_type, title, link, body, run_id):
    """Turn one article, advisory or post into findings. Returns how many were added."""
    social = source_type == "social"
    if not title:  # social posts have no headline: use the start of the text
        text = strip_html(body).replace("\n\n", " ")
        # The classifier reads both the preview and the body. A clipped CVE
        # can look like a different, valid ID, so finish it before truncating.
        end = 140
        if len(text) > end:
            for match in CVE_PATTERN.finditer(text):
                if match.start() >= end:
                    break
                if match.end() > end:
                    end = match.end()
                    break
        title = text[:end] + ("…" if len(text) > end else "")
    added = 0
    summary = make_summary(title, body)
    results = analyse_article(title, body)
    for cve, r in results.items():
        kind = "poc" if source_type == "exploit" else classify(r)
        if social and kind == "cve":
            continue  # social: only exploitation/malware posts (bots announce every CVE)
        state["findings"].append({
            "cve": cve, "kind": kind, "source": source, "source_type": source_type,
            "direct": kind in r["direct"],
            "title": title, "link": link,
            "malware": sorted(r["names"]), "terms": sorted(r["malware"] | r["terms"]),
            "summary": summary,
            "time": now_utc().isoformat(timespec="seconds"), "run": run_id,
        })
        added += 1
    if not results and source_type not in ("social", "exploit") and title_is_malware_news(title):
        opening = title + ". " + strip_html(body)[:2500]
        _, _, names = sentence_signals(opening)
        state["findings"].append({
            "cve": None, "kind": "malware_news", "source": source, "source_type": source_type,
            "title": title, "link": link, "malware": sorted(names), "terms": [],
            "mtypes": labels_found(opening, MALWARE_TYPES),
            "delivery": labels_found(opening, DELIVERY_METHODS),
            "summary": summary,
            "time": now_utc().isoformat(timespec="seconds"), "run": run_id,
        })
        added += 1
    return added


def _download_feed(feed):
    """Fetch and parse one feed. Never raises: returns (feed, items or None, error or None)."""
    try:
        return feed, parse_feed(fetch(feed["url"], timeout=FEED_TIMEOUT)), None
    except Exception as err:  # any failure (timeouts, dropped connections, bad XML) skips just this feed
        return feed, None, err


def check_feeds(state, feeds, run_id):
    seen = link_memory(state)
    today = now_utc().date().isoformat()
    feeds_read = set(state.get("feeds_read", []))
    reached = 0

    # Download all feeds at once (a slow site no longer holds up the others), then process in order.
    with ThreadPoolExecutor(max_workers=FEED_WORKERS) as pool:
        results = list(pool.map(_download_feed, feeds))

    for feed, items, err in results:
        name, kind = feed["name"], feed.get("type", "news")
        if err is not None or not any(link for _, link, _ in items):
            record_health(state, name, err or ValueError("No usable feed items"))
            continue
        first_read = name not in feeds_read
        feeds_read.add(name)
        new_matches = 0
        failure = None
        for title, link, body in items:
            if not link or link in seen:
                continue
            try:
                if not first_read:
                    new_matches += record_item(state, name, kind, title, link, body, run_id)
                seen[link] = today
            except Exception as err:
                failure = err  # leave the failed item eligible for retry
        record_health(state, name, failure)
        if failure is None:
            reached += 1
        note = " (first read: saved without alerts)" if first_read else ""
        log(f"{name}: {len(items)} items, {new_matches} new CVE matches{note}")

    state["feeds_read"] = sorted(feeds_read)
    return reached


# ---------------------------------------------------------------------------
# Optional social sources: Bluesky (free login) and X/Twitter (paid API)
# ---------------------------------------------------------------------------

def remember_post(state, link, source):
    """True if this post is new. The first time a source is read, only remember."""
    seen = link_memory(state)
    if link in seen:
        return False
    seen[link] = now_utc().date().isoformat()
    return source in state.get("feeds_read", [])


def check_bluesky(state, config, run_id):
    handle = os.environ.get("BLUESKY_HANDLE", "").strip()
    password = os.environ.get("BLUESKY_APP_PASSWORD", "").strip()
    settings = config.get("bluesky", {})
    if not (handle and password and settings.get("queries")):
        return None
    last = parse_time(state.get("bluesky_last"))
    if last and now_utc() - last < timedelta(minutes=settings.get("every_minutes", 15) - 1):
        return None  # logins are rate-limited, so Bluesky is searched less often
    session = json.loads(fetch(
        "https://bsky.social/xrpc/com.atproto.server.createSession",
        data=json.dumps({"identifier": handle, "password": password}).encode(),
        headers={"Content-Type": "application/json"}))
    auth = {"Authorization": f"Bearer {session['accessJwt']}"}
    state["bluesky_last"] = now_utc().isoformat(timespec="seconds")
    added = 0
    failure = None
    for query in settings["queries"]:
        url = ("https://bsky.social/xrpc/app.bsky.feed.searchPosts?sort=latest&limit="
               f"{settings.get('limit', 25)}&q=" + urllib.parse.quote(query))
        try:
            posts = json.loads(fetch(url, headers=auth))["posts"]
        except Exception as err:
            failure = err
            continue
        for post in posts:
            rkey = post.get("uri", "").rsplit("/", 1)[-1]
            who = post.get("author", {}).get("handle", "")
            link = f"https://bsky.app/profile/{who}/post/{rkey}"
            if remember_post(state, link, "Bluesky"):
                added += record_item(state, f"Bluesky @{who}", "social", "",
                                     link, post.get("record", {}).get("text", ""), run_id)
    if failure is not None:
        raise failure
    if "Bluesky" not in state["feeds_read"]:
        state["feeds_read"].append("Bluesky")
        log("Bluesky: first read, saved posts without alerts")
    log(f"Bluesky: {added} new CVE matches")
    return added


def check_x(state, config, run_id):
    token = os.environ.get("X_BEARER_TOKEN", "").strip()
    settings = config.get("x", {})
    if not (token and settings.get("query")):
        return None
    today = now_utc().date().isoformat()
    usage = state.get("x_reads", {})
    if usage.get("date") != today:
        usage = {"date": today, "count": 0}
    remaining = settings.get("max_reads_per_day", 150) - usage["count"]
    want = min(settings.get("max_per_run", 20), remaining)
    if want < 10:  # X requires at least 10 results per request
        log("X: daily read budget used up, skipping until tomorrow (UTC)")
        return None
    params = {"query": settings["query"], "max_results": str(min(want, 100)),
              "tweet.fields": "created_at", "expansions": "author_id", "user.fields": "username"}
    if state.get("x_since_id"):
        params["since_id"] = state["x_since_id"]
    url = "https://api.x.com/2/tweets/search/recent?" + urllib.parse.urlencode(params)
    data = json.loads(fetch(url, headers={"Authorization": f"Bearer {token}"}))
    if data.get("errors") and "data" not in data:
        raise ValueError("X did not return search results")
    tweets = data.get("data", [])
    users = {u["id"]: u.get("username", "") for u in data.get("includes", {}).get("users", [])}
    usage["count"] += len(tweets)
    state["x_reads"] = usage
    if data.get("meta", {}).get("newest_id"):
        state["x_since_id"] = data["meta"]["newest_id"]
    added = 0
    for t in tweets:
        who = users.get(t.get("author_id"), "i")
        link = f"https://x.com/{who}/status/{t['id']}"
        if remember_post(state, link, "X"):
            added += record_item(state, f"X @{who}", "social", "", link, t.get("text", ""), run_id)
    if "X" not in state["feeds_read"]:
        state["feeds_read"].append("X")
        log("X: first read, saved posts without alerts")
    log(f"X: {len(tweets)} posts read (today's total {usage['count']}), {added} new CVE matches")
    return added


# ---------------------------------------------------------------------------
# GitHub: PoC repositories, Metasploit modules, Nuclei templates, advisory database
# (uses the token GitHub Actions provides automatically, through GitHub's official API)
# ---------------------------------------------------------------------------

def github_api(path, token):
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return json.loads(fetch("https://api.github.com" + path, headers=headers))


def check_github(state, config, run_id):
    settings = config.get("github", {})
    if not any(settings.get(k) for k in ("advisory_severities", "poc_queries", "commit_repos")):
        return None
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    added = 0

    def seen_first(source):
        if source not in state["feeds_read"]:
            state["feeds_read"].append(source)
            log(f"{source}: first read, saved items without alerts")

    # 1) Newly created repositories named after a CVE: usually PoCs (sometimes fake ones)
    since = (now_utc() - timedelta(days=2)).date().isoformat()
    for query in settings.get("poc_queries", []):
        q = urllib.parse.quote(f"{query} created:>={since}")
        try:
            repos = github_api(f"/search/repositories?q={q}&sort=updated&order=desc&per_page=50",
                               token).get("items", [])
        except Exception as err:
            log(f"GitHub PoC search '{query}' failed: {err}")
            continue
        for r in repos:
            text = f"{r.get('full_name', '')} {r.get('description') or ''}"
            if len({c.upper() for c in CVE_PATTERN.findall(text)}) > 3:
                continue  # big collections of many CVEs, not a specific PoC
            if remember_post(state, r["html_url"], "GitHub PoC"):
                added += record_item(state, "GitHub PoC repository", "exploit",
                                     f"{r['full_name']}: {r.get('description') or 'no description'}",
                                     r["html_url"], r.get("description") or "", run_id)
    seen_first("GitHub PoC")

    # 2) Recent commits to exploit/detection projects that name a CVE
    for item in settings.get("commit_repos", []):
        try:
            commits = github_api(f"/repos/{item['repo']}/commits?per_page=50", token)
        except Exception as err:
            log(f"GitHub {item['name']} commits failed: {err}")
            continue
        for c in commits:
            message = (c.get("commit", {}).get("message") or "").strip()
            if not CVE_PATTERN.search(message):
                continue
            headline = message.splitlines()[0][:200]
            if remember_post(state, c["html_url"], item["name"]):
                added += record_item(state, item["name"], "exploit", headline,
                                     c["html_url"], message[:1500], run_id)
        seen_first(item["name"])

    # 3) GitHub's reviewed advisory database (open-source packages)
    failure = None
    for severity in settings.get("advisory_severities", []):
        try:
            advisories = github_api(f"/advisories?type=reviewed&severity={severity}"
                                    "&sort=published&direction=desc&per_page=50", token)
        except Exception as err:
            failure = err
            continue
        for a in advisories:
            if not a.get("cve_id"):
                continue
            body = f"{(a.get('description') or a.get('summary', ''))[:1500]}\n\nCVE: {a['cve_id']}"
            packages=intel.package_info(a)
            if packages:
                state.setdefault("package_advisories",{})[a["cve_id"]] = packages
            if remember_post(state, a["html_url"], "GitHub Advisory Database"):
                added += record_item(state, "GitHub Advisory Database", "vendor",
                                     a.get("summary", a["cve_id"]), a["html_url"], body, run_id)
    if failure is not None:
        raise failure
    if settings.get("advisory_severities"):
        seen_first("GitHub Advisory Database")
    log(f"GitHub: {added} new CVE matches")
    return added if settings.get("advisory_severities") else None


# ---------------------------------------------------------------------------
# Dashboard data: a small public feed.json the portfolio page reads
# ---------------------------------------------------------------------------

def write_dashboard(state, kev, sources_watched):
    """Last 7 days of findings plus summary numbers, written to feed.json."""
    week_ago = now_utc() - timedelta(days=7)
    recent = [f for f in state.get("findings", []) if (parse_time(f.get("time")) or week_ago) >= week_ago]
    recent.sort(key=lambda f: f.get("time", ""), reverse=True)

    items, seen = [], set()
    for f in recent:
        key = (f.get("cve") or f["link"], f["kind"])
        if key in seen:
            continue
        seen.add(key)
        items.append({
            "time": f.get("time"), "kind": f["kind"], "cve": f.get("cve"),
            "title": f.get("title", "")[:200], "link": f.get("link"), "source": f.get("source"),
            "source_type": f.get("source_type"), "malware": f.get("malware", [])[:5],
            "cvss": f.get("cvss"), "epss": f.get("epss"),
            "in_kev": None if not kev and f.get("cve") else f.get("cve") in kev,
            "confidence": confidence(f, kev),
            "mtypes": f.get("mtypes", []),
        })

    by_day = {}
    for f in recent:
        day = (parse_time(f["time"]) or now_utc()).astimezone(IST).date().isoformat()
        by_day[day] = by_day.get(day, 0) + 1
    days = [(now_utc().astimezone(IST).date() - timedelta(days=d)).isoformat() for d in range(6, -1, -1)]

    def top(counter, n=6):
        return [{"name": k, "count": v} for k, v in sorted(counter.items(), key=lambda x: -x[1])[:n]]

    malware, sources = {}, {}
    for f in recent:
        for name in f.get("malware", []):
            malware[name] = malware.get(name, 0) + 1
        sources[f["source"]] = sources.get(f["source"], 0) + 1

    # Findings per checked source, so the site can tell a quiet source from a failed one.
    # Bluesky and X findings carry the account name, but each search is checked as one source.
    counts = dict.fromkeys(state.get("source_health", {}), 0)
    for name, n in sources.items():
        checked = name if name in counts else name.split(" @")[0]
        if checked in counts:
            counts[checked] += n

    def unique_cves(kind):
        return len({f["cve"] for f in recent if f["kind"] == kind and f.get("cve")})

    feed = {
        "generated": now_utc().isoformat(timespec="seconds"),
        "source_health": state.get("source_health", {}),
        "source_findings": counts,
        "sources_watched": sources_watched,
        "totals": {
            "new_cves": len({f["cve"] for f in recent if f.get("cve")}),
            "exploited": unique_cves("exploited"),
            "malware_linked": unique_cves("malware"),
            "public_exploits": unique_cves("poc"),
            "kev_added": unique_cves("kev"),
            "malware_stories": len({f["link"] for f in recent if f["kind"] == "malware_news"}),
        },
        "per_day": [{"day": d, "count": by_day.get(d, 0)} for d in days],
        "top_malware": top(malware),
        "top_sources": top(sources),
        "items": items[:150],
        "weekly_items": items,
        "review": [{"cve":f["cve"],"time":f["time"],"kind":f["kind"],
                    "title":f["title"],"source":f["source"],"link":f["link"],
                    "product":kev.get(f["cve"],{}).get("product"),
                    "vendor":kev.get(f["cve"],{}).get("vendorProject"),
                    "in_kev":f["in_kev"]} for f in items if f["cve"] and f["kind"]!="poc"][:1200],
    }
    intel.publish(feed,state,recent,kev,now_utc())
    (HERE / "feed.json").write_text(json.dumps(feed, ensure_ascii=False, indent=1), encoding="utf-8")


# ---------------------------------------------------------------------------
# Enrichment: NVD (CVSS, product) and FIRST EPSS
# ---------------------------------------------------------------------------

NVD_LIMIT = {"until": 0.0, "fails": 0, "noted": False}


def nvd_budget(seconds):
    """Allow NVD lookups for this many seconds from now. After that, messages go out without CVSS."""
    NVD_LIMIT.update(until=time.monotonic() + seconds, fails=0, noted=False)


def nvd_lookup(state, cve, api_key):
    cache = state.setdefault("nvd_cache", {})
    cached = cache.get(cve)
    if cached and (now_utc() - (parse_time(cached.get("time")) or now_utc())).days < 3:
        return cached
    if time.monotonic() > NVD_LIMIT["until"] or NVD_LIMIT["fails"] >= 3:
        if not NVD_LIMIT["noted"]:
            NVD_LIMIT["noted"] = True
            why = "NVD is not responding" if NVD_LIMIT["fails"] >= 3 else "NVD time budget used up"
            log(f"{why}: sending the remaining alerts without CVSS")
        return cached or {}
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + urllib.parse.quote(cve)
    headers = {"apiKey": api_key} if api_key else {}
    info = {"time": now_utc().isoformat(timespec="seconds")}
    try:
        data = json.loads(fetch(url, timeout=12, headers=headers))
        NVD_LIMIT["fails"] = 0
        vulns = data.get("vulnerabilities", [])
        if vulns:
            c = vulns[0]["cve"]
            metrics = c.get("metrics", {})
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    m = metrics[key][0].get("cvssData", {})
                    info["cvss"] = m.get("baseScore")
                    info["severity"] = m.get("baseSeverity") or metrics[key][0].get("baseSeverity")
                    break
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            info["description"] = desc[:300]
    except Exception as err:  # NVD is often slow; never let it break the alerts
        NVD_LIMIT["fails"] += 1
        log(f"NVD lookup failed for {cve}: {err}")
        return cached or {}
    cache[cve] = info
    if time.monotonic() < NVD_LIMIT["until"]:
        time.sleep(0.7 if api_key else 6.5)  # NVD allows 5 requests per 30 s without a key
    return info


def epss_lookup(cves):
    scores = {}
    for i in range(0, len(cves), 50):
        batch = cves[i:i + 50]
        try:
            data = json.loads(fetch("https://api.first.org/data/v1/epss?cve=" + ",".join(batch), timeout=15))
            for row in data.get("data", []):
                scores[row["cve"].upper()] = float(row.get("epss", 0))
        except Exception as err:
            log(f"EPSS lookup failed: {err}")
    return scores


# ---------------------------------------------------------------------------
# Building messages
# ---------------------------------------------------------------------------

MAX_ALERT_LOOKUPS = 30  # most CVEs to look up in NVD for instant alerts per run
DIVIDER = "━━━━━━━━━━━━━━━━━━"


def severity_of(cvss, given=None):
    if given:
        return given.title()
    if cvss is None:
        return None
    return "Critical" if cvss >= 9 else "High" if cvss >= 7 else "Medium" if cvss >= 4 else "Low"


SEVERITY_ICON = {"Critical": "🟥", "High": "🟧", "Medium": "🟨", "Low": "🟩"}


def found_time(f):
    t = parse_time(f.get("time")) or now_utc()
    return t.astimezone(IST).strftime("%d %b %Y, %I:%M %p IST").replace(" 0", " ").lstrip("0")


def score_line(cve, info, epss, kev):
    """'CVSS 9.9 (Critical) · EPSS 87.0% · in KEV' for one CVE."""
    bits = []
    if info.get("cvss") is not None:
        bits.append(f"CVSS {info['cvss']} ({severity_of(info['cvss'], info.get('severity'))})")
    else:
        bits.append("CVSS unavailable")
    bits.append(f"EPSS {epss[cve] * 100:.1f}%" if cve in epss else "EPSS n/a")
    bits.append("KEV unavailable" if not kev else "in KEV ✅" if cve in kev else "not in KEV")
    return " · ".join(bits)


class AlertPolicy:
    """Notification preferences never remove source findings from the dashboard."""

    def __init__(self, config):
        watch = config.get("watchlist", {})
        terms = [term.strip() for term in watch.get("terms", []) if term.strip()]
        self.watch_patterns = [(term, phrase_regex([term])) for term in terms]
        self.mute = watch.get("mute_other_new_cves", False)
        self.vendors = [(name, phrase_regex([name] + products))
                        for name, products in config.get("vendors", {}).items()
                        if not name.startswith("_")]
        self.minimum = config.get("grouping", {}).get("min_alerts_per_vendor", 0)
        self.news = config.get("malware_news", {}).get("alerts", False)
        alerts = config.get("alerts", {})
        self.digest_social_sources = {s.strip().casefold() for s in alerts.get("digest_social_sources", [])}
        self.mode = alerts.get("new_cve_instant", "all")
        self.cutoff = alerts.get("critical_cvss", 9.0)
        if self.mode not in {"all", "none", "watchlist_critical"}:
            raise ValueError("Unknown alerts.new_cve_instant mode")

    def identify(self, findings, nvd, entry):
        """Prefer CVE-specific vendor evidence over a potentially shared headline."""
        description = nvd.get("description", "")
        article = "\n".join(f.get(field, "") or "" for f in findings
                            for field in ("title", "summary"))
        product = f"{entry.get('vendorProject', '')} {entry.get('product', '')}"
        text = "\n".join([article, description, product, entry.get("shortDescription", "")])
        watch = next((term for term, pattern in self.watch_patterns if pattern.search(text)), "")
        vendor = entry.get("vendorProject")
        if not vendor and self.minimum > 0 and not watch:
            for evidence in (description, article):
                matches = [v for v, pattern in self.vendors if pattern.search(evidence)]
                if matches:
                    vendor = matches[0] if len(matches) == 1 else None
                    break
        return watch, vendor

    def defer_social(self, finding):
        return (finding["kind"] == "exploited" and finding.get("source_type") == "social"
                and finding.get("source", "").casefold() in self.digest_social_sources)

    def allow_plain(self, watch, score):
        return self.mode == "all" or (self.mode == "watchlist_critical" and bool(watch)
                                      and score is not None and score >= self.cutoff)

    def batches(self, items, vendors):
        """Group only eligible items, preserving first occurrence order."""
        groups = defaultdict(list)
        if self.minimum > 0:
            for item in items:
                if vendors.get(item):
                    groups[vendors[item]].append(item)
        for item in items:
            vendor = vendors.get(item)
            group = groups.get(vendor)
            if group and len(group) >= self.minimum:
                if item == group[0]:
                    yield vendor, group
            else:
                yield None, [item]


def design_card(finding, kev, info, epss, signal, prior, watch, packages):
    """One message per CVE. Confidence always belongs to the individual claim."""
    c,kind=finding["cve"],finding["kind"]
    rating=confidence(finding,kev)
    entry=kev.get(c,{})
    is_update=bool(prior)
    title={"kev":"🔴 CISA KEV addition","exploited":"🟠 Exploitation reported",
           "malware":"🟣 Possible malware link","cve":"🔵 New CVE"}[kind]
    if kind=="exploited" and signal.get("stage")=="Early report":
        title="🟠 Early warning · exploitation reported"
    if is_update:
        title=("🔴 Threat escalation · CISA KEV" if kind=="kev" else
               "🟠 Evidence update · "+("Malware association" if kind=="malware" else "Exploitation report"))
    lines=[f"<b>{title}</b>", cve_link(c)]
    product=" · ".join(filter(None,(entry.get("vendorProject"),entry.get("product"))))
    if product:
        lines.append(esc(product[:110]))
    lines.append(esc(finding["title"][:195]))
    lines.append("\n"+esc(score_line(c,info.get(c,{}),epss,kev)))
    if rating:
        before=prior.get("level") if prior.get("kind") in (kind,"exploited") and kind!="malware" else None
        if kind=="malware" and prior.get("kind")=="malware":
            before=prior.get("level")
        transition=before+" → " if before and before!=rating["level"] else ""
        label=confidence_text(rating).replace(" · "," · "+transition,1)
        lines.append("<b>Confidence</b> · "+esc(label))
    if signal.get("sources") and kind in ("kev","exploited"):
        lines.append(f"Reporting sources · {signal['sources']} · Distinct direct reports · {signal['independent']}")
        if signal.get("first") and kind=="kev":
            start=intel.moment(signal["first"])
            if start and signal["first"]<finding["time"]:
                lines.append("First report observed · "+start.astimezone(IST).strftime("%d %b %H:%M IST"))
        if signal.get("corroborated") and kind=="exploited":
            lines.append("Multiple publishers report exploitation. Original reporting may overlap.")
    lines.append("Source · "+esc(finding["source"][:100]))
    if finding.get("malware"):
        lines.append("Named in report · "+esc(", ".join(finding["malware"][:4])[:120]))
    if entry.get("knownRansomwareCampaignUse")=="Known":
        lines.append("CISA reports ransomware use")
    for package in packages[:2]:
        if package.get("fixed"):
            lines.append("First fixed · "+esc(package["name"][:80]+" "+package["fixed"][:48]))
    action=entry.get("requiredAction") or "Check affected versions and vendor guidance. Review relevant activity before closing."
    lines.extend(("\n<b>Recommended action</b>",esc(action[:255])))
    if entry.get("dueDate"):
        lines.append("CISA due date · "+esc(entry["dueDate"]))
    buttons=article_buttons(finding.get("link") or "",[c],kev,finding.get("source_type"))
    buttons=[(label,url) for label,url in buttons if url.startswith("https://") and len(url)<900 and url!=nvd_link(c)]
    buttons.extend([("NVD",nvd_link(c)),("Dashboard",intel.SITE+"#cve/"+c)])
    msg={"text":"\n".join(lines),"buttons":buttons,"level":rating["level"] if rating else None,
         "multi":bool(kind=="exploited" and signal.get("corroborated"))}
    return single_card(msg,finding,watch)


def instant_alerts(state, kev, run_id, api_key="", *, policy):
    """Turn this run's new findings into Telegram messages (dicts with text and buttons)."""
    alerted = state.setdefault("alerted", {})
    fresh = [f for f in state["findings"] if f.get("run") == run_id]
    # Messages still waiting in the outbox count as alerted, so they aren't planned twice.
    known = dict(alerted)
    for m in state.get("outbox", []):
        for key, when in m.get("keys", []):
            known.setdefault(key, when)

    # A CVE is alerted again only when its news gets more serious:
    # plain CVE -> exploited -> malware -> KEV. Ten copies of one story send one alert.
    best = {}
    for key in known:
        cve, _, kind = key.partition("|")
        best[cve] = max(best.get(cve, -1), KIND_RANK.get(kind, 0))
    # Pick one highest-priority card per CVE, even when several feeds report
    # different stages in one run. Shared cards must never be edited for one CVE.
    candidates = defaultdict(list)
    news = {}
    poc_by_link = {}
    for f in (x for x in fresh if x["kind"] == "poc"):
        key = f"{f['cve']}|poc"
        if key in known:
            continue  # one exploit alert per CVE
        known[key] = f["time"]
        best[f["cve"]] = max(best.get(f["cve"], -1), 0)  # no separate "new CVE" card later
        poc_by_link.setdefault(f["link"], []).append(f)
    for f in fresh:
        if f["kind"] == "malware_news":
            if policy.news:
                news.setdefault(f["link"], f)
        elif f["kind"] in KIND_RANK:
            candidates[f["cve"]].append(f)

    def priority(f):
        rating = confidence(f, kev)
        # Prefer an immediate source over a digest-only post for the same claim.
        return KIND_RANK[f["kind"]], not policy.defer_social(f), rating["score"] if rating else 0

    chosen = {c: max(items, key=priority) for c, items in candidates.items()}
    signals=intel.track(state,kev,now_utc())
    queued={m.get("cve") for m in state.get("outbox",[])}
    def stronger(c, f):
        if f["kind"] not in ("exploited","malware") or c in queued:
            return False
        prev=state.get("cards",{}).get(c,{})
        if prev.get("kind")!=f["kind"] or not prev.get("level"):
            return False
        if KIND_RANK[f["kind"]]!=best.get(c):
            return False
        level=confidence(f,kev)["level"]
        return (intel.LEVELS[level]>intel.LEVELS.get(prev["level"],4) or
                (f["kind"]=="exploited" and signals.get(c,{}).get("corroborated")
                 and not prev.get("multi") and intel.LEVELS[level]>=intel.LEVELS.get(prev["level"],4)))
    selected = [c for c, f in chosen.items() if KIND_RANK[f["kind"]] > best.get(c, -1) or stronger(c,f)]
    selected.sort(key=lambda c: priority(chosen[c]), reverse=True)
    # Use the finite NVD budget on urgent findings and likely watchlist matches first.
    def lookup_priority(c):
        rank = KIND_RANK[chosen[c]["kind"]]
        return rank, bool(policy.identify(candidates[c], {}, kev.get(c, {}))[0])

    lookups = sorted(selected, key=lookup_priority, reverse=True)
    lookups.extend(f["cve"] for group in poc_by_link.values() for f in group)
    lookups = list(dict.fromkeys(lookups))
    epss = epss_lookup(lookups) if lookups else {}
    info = {c: nvd_lookup(state, c, api_key) for c in lookups[:MAX_ALERT_LOOKUPS]}
    for f in fresh:
        c = f.get("cve")
        if c in info or c in epss:
            f["cvss"] = info.get(c, {}).get("cvss")
            f["epss"] = epss.get(c)

    messages, plain, vendors, watches = [], [], {}, {}
    for c in selected:
        f = chosen[c]
        evidence = info.get(c) or state.get("nvd_cache", {}).get(c, {})
        watch, vendor = policy.identify(candidates[c], evidence, kev.get(c, {}))
        # Leave the claim unacknowledged so a later independent report can still alert.
        if policy.defer_social(f) and not watch and c not in kev and c not in state.get("kev", []):
            continue
        watches[c] = watch
        if f["kind"] == "cve":
            if policy.allow_plain(watch, info.get(c, {}).get("cvss")):
                plain.append(c)
                if not watch and c not in kev:
                    vendors[c] = vendor
            continue
        messages.append(design_card(f,kev,info,epss,signals.get(c,{}),state.get("cards",{}).get(c,{}),
                                    watch,state.get("package_advisories",{}).get(c,[])))

    for group in poc_by_link.values():
        msg = render_poc(group, kev, info, epss)
        msg["keys"] = [[f"{f['cve']}|poc", f["time"]] for f in group]
        messages.append(msg)

    for vendor, members in policy.batches(plain, vendors):
        if vendor:
            # Leave room for the heading, source links and Telegram's length limit.
            for i in range(0, len(members), 15):
                batch = members[i:i + 15]
                lines = [f"🆕 <b>NEW CVEs · {esc(vendor)}</b>"]
                for c in batch:
                    lines.append(f"{cve_link(c)} · {esc(score_line(c, info.get(c, {}), epss, kev))}")
                messages.append({"text": "\n".join(lines), "silent": policy.mute,
                                 "keys": [[f"{c}|cve", chosen[c]["time"]] for c in batch]})
        else:
            c = members[0]
            f = chosen[c]
            msg = design_card(f,kev,info,epss,signals.get(c,{}),{},watches[c],state.get("package_advisories",{}).get(c,[]))
            msg["silent"] = policy.mute and not watches[c] and c not in kev
            messages.append(msg)
    for f in news.values():
        messages.append(dict(render_malware_news(f), standalone=True))
    return messages


def single_card(msg, finding, watch):
    c, kind = finding["cve"], finding["kind"]
    if watch:
        msg["text"] = f"👀 <b>WATCHLIST · {esc(watch)}</b>\n" + msg["text"]
    msg.update(cve=c, kind=kind, keys=[[f"{c}|{kind}", finding["time"]]])
    return msg


def article_buttons(link, cves, kev, source_type="news"):
    label = {"social": "💬 Open post", "vendor": "📖 Read advisory",
             "government": "📖 Read advisory"}.get(source_type, "📖 Read article")
    buttons = [(label, link)] if link.startswith("http") else []
    if cves:
        buttons.append(("🔎 NVD", nvd_link(cves[0])))
    if any(c in kev for c in cves):
        buttons.append(("🛡 CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"))
    return buttons


def render_card(group, kev, info, epss):
    """Compact card for a CVE that isn't known to be exploited."""
    first = group[0]
    cves = sorted({f["cve"] for f in group})
    scores = [info.get(c, {}).get("cvss") for c in cves]
    worst = max((x for x in scores if x is not None), default=None)
    sev = severity_of(worst)
    where = "VENDOR ADVISORY" if first["source_type"] == "vendor" else "NEW CVE"
    head = f"🆕 <b>{where}</b>" + (f" · {SEVERITY_ICON.get(sev, '')} <b>{sev.upper()}</b>" if sev else "")
    lines = [head, DIVIDER, f"<b>{esc(first['title'])}</b>", ""]
    for c in cves[:5]:
        lines.append(f"<code>{c}</code>")
        lines.append(f"📊 {esc(score_line(c, info.get(c, {}), epss, kev))}")
    if len(cves) > 5:
        lines.append(f"…and {len(cves) - 5} more CVEs")
    lines += ["", f"📰 {esc(first['source'])}", f"🕒 {found_time(first)}"]
    if first.get("summary"):
        short = first["summary"]
        short = short if len(short) <= 220 else short[:217].rsplit(" ", 1)[0] + "…"
        lines += ["", f"<i>{esc(short)}</i>"]
    return {"text": "\n".join(lines), "buttons": article_buttons(first["link"], cves, kev, first["source_type"])}


def render_detailed(group, top, kev, info, epss):
    """Full report for a CVE that is exploited or linked to malware."""
    first = group[0]
    cves = sorted({f["cve"] for f in group})
    if top == KIND_RANK["malware"]:
        label = "🦠 <b>POSSIBLE MALWARE LINK</b>"
    else:
        label = "⚠️ <b>EXPLOITATION REPORTED</b>"
    scores = [info.get(c, {}).get("cvss") for c in cves]
    sev = severity_of(max((x for x in scores if x is not None), default=None))
    if sev:
        label += f" · {SEVERITY_ICON.get(sev, '')} <b>{sev.upper()}</b>"
    names = sorted({n for f in group for n in f["malware"]})
    terms = sorted({t for f in group for t in f["terms"]})

    lines = [label, DIVIDER, f"<b>{esc(first['title'])}</b>"]
    if first.get("summary"):
        lines += ["", "📝 <b>Summary</b>", f"<blockquote>{esc(first['summary'])}</blockquote>"]
    lines += ["", "🔢 <b>CVE details</b>"]
    for c in cves[:8]:
        lines.append(f"• <code>{c}</code>  {esc(score_line(c, info.get(c, {}), epss, kev))}")
        desc = info.get(c, {}).get("description")
        if desc and len(cves) <= 3:
            lines.append(f"   <i>{esc(desc if len(desc) <= 180 else desc[:177].rsplit(' ', 1)[0] + '…')}</i>")
    if len(cves) > 8:
        lines.append(f"…and {len(cves) - 8} more CVEs")
    lines.append("")
    if names:
        lines.append(f"🦠 <b>Malware:</b> {esc(', '.join(names))}")
    if terms:
        lines.append(f"🔍 <b>Keywords:</b> {esc(', '.join(terms[:8]))}")
    in_kev = [c for c in cves if c in kev]
    status = ", ".join(in_kev) + " listed" if in_kev else "not listed yet" if kev else "unavailable"
    lines.append("🛡 <b>CISA KEV:</b> " + status)
    lines.append(f"📰 <b>Source:</b> {esc(first['source'])}")
    lines.append(f"🕒 <b>Found:</b> {found_time(first)}")
    return {"text": "\n".join(lines), "buttons": article_buttons(first["link"], cves, kev, first["source_type"])}


def render_kev(f, kev, info, epss):
    """Full report for a new CISA KEV entry."""
    cve = f["cve"]
    e = kev.get(cve, {})
    i = info.get(cve, {})
    sev = severity_of(i.get("cvss"), i.get("severity"))
    label = "🔴 <b>NEW IN CISA KEV · ACTIVELY EXPLOITED</b>"
    if sev:
        label += f" · {SEVERITY_ICON.get(sev, '')} <b>{sev.upper()}</b>"
    lines = [label, DIVIDER, f"<b>{esc(e.get('vulnerabilityName') or cve)}</b>"]
    if f.get("summary"):
        lines += ["", "📝 <b>Summary</b>", f"<blockquote>{esc(f['summary'])}</blockquote>"]
    lines += ["", "🔢 <b>CVE details</b>",
              f"• <code>{cve}</code>  {esc(score_line(cve, i, epss, kev))}",
              "",
              f"🏢 <b>Product:</b> {esc(e.get('vendorProject'))} {esc(e.get('product'))}",
              f"📅 <b>Added:</b> {esc(e.get('dateAdded'))} · <b>Federal due date:</b> {esc(e.get('dueDate'))}"]
    if f.get("ransomware"):
        lines.append("🟠 <b>Known ransomware use</b>")
    if e.get("requiredAction"):
        action = e["requiredAction"]
        lines.append(f"🛠 <b>Action:</b> {esc(action if len(action) <= 200 else action[:197] + '…')}")
    lines.append(f"🕒 <b>Found:</b> {found_time(f)}")
    buttons = [("🔎 NVD", nvd_link(cve)),
               ("🛡 CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")]
    return {"text": "\n".join(lines), "buttons": buttons}


def render_poc(group, kev, info, epss):
    """Report for a newly published exploit, PoC, Metasploit module or Nuclei template."""
    first = group[0]
    cves = sorted({f["cve"] for f in group})
    scores = [info.get(c, {}).get("cvss") for c in cves]
    sev = severity_of(max((x for x in scores if x is not None), default=None))
    label = "💥 <b>PUBLIC EXPLOIT AVAILABLE</b>"
    if sev:
        label += f" · {SEVERITY_ICON.get(sev, '')} <b>{sev.upper()}</b>"
    lines = [label, DIVIDER, f"<b>{esc(first['title'])}</b>"]
    if first.get("summary") and first["summary"] != first["title"]:
        lines += ["", "📝 <b>Details</b>", f"<blockquote>{esc(first['summary'])}</blockquote>"]
    lines += ["", "🔢 <b>CVE details</b>"]
    for c in cves[:6]:
        lines.append(f"• <code>{c}</code>  {esc(score_line(c, info.get(c, {}), epss, kev))}")
        desc = info.get(c, {}).get("description")
        if desc and len(cves) <= 2:
            lines.append(f"   <i>{esc(desc if len(desc) <= 180 else desc[:177].rsplit(' ', 1)[0] + '…')}</i>")
    lines += ["", f"🧰 <b>Exploit source:</b> {esc(first['source'])}"]
    if first["source"].startswith("GitHub PoC"):
        lines.append("⚠️ <i>Unverified GitHub repository. Fake PoCs that hide malware are common, "
                     "so don't run it outside an isolated lab.</i>")
    lines.append(f"🕒 <b>Found:</b> {found_time(first)}")
    buttons = [("💥 View exploit", first["link"])] if first["link"].startswith("http") else []
    buttons.append(("🔎 NVD", nvd_link(cves[0])))
    return {"text": "\n".join(lines), "buttons": buttons}


def render_malware_news(f):
    """Threat profile card for a malware article that names no CVE."""
    lines = ["🧬 <b>MALWARE ACTIVITY · NO CVE</b>", DIVIDER, f"<b>{esc(f['title'])}</b>", ""]
    lines.append(f"🦠 <b>Family:</b> {esc(', '.join(f['malware'])) if f['malware'] else 'not named'}")
    types = f.get("mtypes") or []
    lines.append(f"🏷 <b>Type:</b> {esc(', '.join(types)) if types else 'not stated'}")
    delivery = f.get("delivery") or []
    lines.append(f"📨 <b>Delivery:</b> {esc(', '.join(delivery)) if delivery else 'not stated'}")
    if f.get("summary"):
        lines += ["", "📝 <b>Summary</b>", f"<blockquote>{esc(f['summary'])}</blockquote>"]
    lines += ["", f"📰 {esc(f['source'])}", f"🕒 {found_time(f)}"]
    buttons = [("📖 Read article", f["link"])] if f["link"].startswith("http") else []
    return {"text": "\n".join(lines), "buttons": buttons}


def build_digest(state, kev, since, api_key, *, policy):
    """Group the last day's findings by CVE and write the digest messages."""
    down = sorted(name for name, row in state.get("source_health", {}).items() if row["failures"] >= 3)
    warning = ""
    if down:
        names = ", ".join(esc(name) for name in down[:8])
        more = f" and {len(down) - 8} more" if len(down) > 8 else ""
        warning = f"\n⚠️ <b>Coverage reduced</b> · 3+ consecutive checks failed for {names}{more}."
    recent = [f for f in state.get("findings", []) if (parse_time(f["time"]) or since) >= since]
    news_only = [f for f in recent if policy.news and f["kind"] == "malware_news"]
    recent = [f for f in recent if f["kind"] != "malware_news"]
    if not recent and not news_only:
        return [f"📋 <b>Daily threat digest · {now_utc().astimezone(IST):%d %b %Y}</b>\n"
                "No new findings in the last 24 hours." + warning]

    by_cve = {}
    evidence = defaultdict(list)
    for f in recent:
        evidence[f["cve"]].append(f)
        c = by_cve.setdefault(f["cve"], {"kinds": set(), "sources": {}, "malware": set(),
                                         "ratings": {}, "ransomware": False})
        c["kinds"].add(f["kind"])
        c["sources"].setdefault(f["source"], f["link"])
        c["malware"] |= set(f.get("malware", []))
        rating = confidence(f, kev)
        if rating:
            previous = c["ratings"].get(rating["claim"])
            if not previous or previous["score"] < rating["score"]:
                c["ratings"][rating["claim"]] = rating
        c["ransomware"] |= bool(f.get("ransomware"))

    for cve, c in by_cve.items():
        c["in_kev"] = cve in kev
        if c["in_kev"] and kev[cve].get("knownRansomwareCampaignUse", "").lower() == "known":
            c["ransomware"] = True

    epss = epss_lookup(sorted(by_cve)) if by_cve else {}

    def rank(item):
        cve, c = item
        strength = max((r["score"] for r in c["ratings"].values()), default=0)
        return (c["in_kev"], strength, "poc" in c["kinds"], len(c["sources"]), epss.get(cve, 0))

    ordered = sorted(by_cve.items(), key=rank, reverse=True)
    vendors = {}
    for index, (cve, c) in enumerate(ordered):
        c["nvd"] = (nvd_lookup(state, cve, api_key) if index < MAX_DIGEST_LOOKUPS
                    else state.get("nvd_cache", {}).get(cve, {}))
        c["watch"], vendor = policy.identify(evidence[cve], c["nvd"], kev.get(cve, {}))
        if c["kinds"] == {"cve"} and not c["watch"] and not c["in_kev"]:
            vendors[cve] = vendor

    def describe(cve, c):
        nvd = c.get("nvd") or {}
        k = kev.get(cve, {})
        product = f"{k.get('vendorProject', '')} {k.get('product', '')}".strip()
        bits = []
        if c["watch"]:
            bits.append(c["watch"])
        if nvd.get("cvss") is not None:
            bits.append(f"CVSS {nvd['cvss']}")
        if cve in epss:
            bits.append(f"EPSS {epss[cve] * 100:.1f}%")
        bits.append("KEV unavailable" if not kev else "in KEV" if c["in_kev"] else "not in KEV")
        if c["ransomware"]:
            bits.append("ransomware use")
        if "poc" in c["kinds"]:
            bits.append("public exploit")
        line = f"• {cve_link(cve)}"
        if product:
            line += f" · {esc(product)}"
        line += f"\n   {esc(' · '.join(bits))}"
        for rating in c["ratings"].values():
            line += "\n   " + esc(confidence_text(rating))
        if c["malware"]:
            line += f"\n   🦠 {esc(', '.join(sorted(c['malware'])))}"
        sources = list(c["sources"].items())
        refs = ", ".join(f'<a href="{html.escape(u, quote=True)}">{esc(s)}</a>' for s, u in sources[:3])
        more = f" +{len(sources) - 3} more" if len(sources) > 3 else ""
        line += f"\n   {len(sources)} source{'s' if len(sources) != 1 else ''}: {refs}{more}"
        if not product and nvd.get("description"):
            d = nvd["description"]
            line += "\n   " + esc(d if len(d) <= 160 else d[:157].rsplit(" ", 1)[0] + "…")
        return line

    watched = [x for x in ordered if x[1]["watch"]]
    ordered = [x for x in ordered if not x[1]["watch"]]
    sections = [
        ("👀 Watchlist", watched),
        ("🔴 New in CISA KEV", [x for x in ordered if "kev" in x[1]["kinds"]]),
        ("🦠 Possible malware links", [x for x in ordered if "kev" not in x[1]["kinds"]
                                   and ("malware" in x[1]["kinds"] or x[1]["malware"])]),
        ("⚠️ Exploitation reported", [x for x in ordered if "exploited" in x[1]["kinds"]
                                      and not (x[1]["kinds"] & {"kev", "malware"})
                                      and not x[1]["malware"]]),
        ("💥 Public exploits published", [x for x in ordered if "poc" in x[1]["kinds"]
                                           and not (x[1]["kinds"] & {"kev", "malware", "exploited"})
                                           and not x[1]["malware"]]),
        ("🆕 Other new CVEs in the news", [x for x in ordered if x[1]["kinds"] == {"cve"}]),
    ]
    sources_count = len({f["source"] for f in recent + news_only})
    header = (f"📋 <b>Daily threat digest · {now_utc().astimezone(IST):%d %b %Y}</b>\n"
              f"{len(by_cve)} CVEs and {len(news_only)} malware stories from {sources_count} sources "
              "in the last 24 hours. Most urgent first.")
    pieces = [header + warning]
    for title, items in sections:
        if items:
            pieces.append(f"\n<b>{title} ({len(items)})</b>")
            for vendor, members in policy.batches([cve for cve, _ in items], vendors):
                if vendor:
                    pieces.append(f"<b>{esc(vendor)} · {len(members)} CVEs</b>")
                pieces.extend(describe(cve, by_cve[cve]) for cve in members)
    if news_only:
        pieces.append(f"\n<b>📰 Malware news without a CVE ({len(news_only)})</b>")
        for f in news_only[:40]:
            extra = f" · 🦠 {esc(', '.join(f['malware']))}" if f["malware"] else ""
            pieces.append(f'• <a href="{html.escape(f["link"], quote=True)}">{esc(f["title"])}</a>'
                          f" · {esc(f['source'])}{extra}")

    # Pack into Telegram-sized messages (limit 4096 characters), never splitting an entry.
    messages, current = [], ""
    for piece in pieces:
        if current and len(current) + len(piece) + 1 > 3900:
            messages.append(current)
            current = ""
        current += ("\n" if current else "") + piece
    if current:
        messages.append(current)
    return messages


def digest_due(state):
    if os.environ.get("FORCE_DIGEST", "").strip().lower() in {"1", "true", "yes"}:
        return True
    now_ist = now_utc().astimezone(IST)
    hour, minute = (int(x) for x in DIGEST_TIME_IST.split(":"))
    if (now_ist.hour, now_ist.minute) < (hour, minute):
        return False
    return state.get("last_digest") != now_ist.date().isoformat()


# ---------------------------------------------------------------------------
# Telegram
# ---------------------------------------------------------------------------

def send_telegram(token, chat_id, text, buttons=None, *, edit_id=None, silent=False):
    """Return the accepted message ID, or None to keep this delivery queued."""
    fields = {"chat_id": chat_id, "text": text[:4096], "parse_mode": "HTML",
              "disable_web_page_preview": "true"}
    if buttons:
        fields["reply_markup"] = json.dumps(
            {"inline_keyboard": [[{"text": label, "url": u} for label, u in buttons[i:i+2]]
                                 for i in range(0,len(buttons),2)]})
    if edit_id:
        fields["message_id"] = edit_id
    elif silent:
        fields["disable_notification"] = "true"
    for _ in range(3):
        method = "editMessageText" if "message_id" in fields else "sendMessage"
        url = f"https://api.telegram.org/bot{token}/{method}"
        payload = urllib.parse.urlencode(fields).encode()
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=payload), timeout=30) as res:
                response = json.load(res)
            if response.get("ok"):
                return response["result"]["message_id"]
            return None
        except urllib.error.HTTPError as err:
            with err:
                body = err.read().decode(errors="replace")
            error = body.lower()
            if err.code == 429:
                try:
                    wait = int(json.loads(body).get("parameters", {}).get("retry_after", 5))
                except (ValueError, TypeError):
                    wait = 5
                time.sleep(wait + 1)
                continue
            if err.code == 400:
                if "message_id" in fields:
                    if "message is not modified" in error:
                        return edit_id
                    if any(reason in error for reason in ("message to edit not found",
                                                          "message can't be edited",
                                                          "message can not be edited",
                                                          "message_id_invalid")):
                        fields.pop("message_id")
                        continue
                if fields.get("parse_mode") and "parse" in error:
                    fields.pop("parse_mode")
                    fields["text"] = html.unescape(re.sub(r"<[^>]+>", "", fields["text"]))
                    continue
            log(f"Telegram {method} failed (HTTP {err.code})")
            return None
        except (OSError, ValueError, KeyError, TypeError):
            log(f"Telegram {method} request failed")
            time.sleep(3)
    return None


def card_tag(token, chat_id, cve, message_id):
    # Bind the ID to this bot, chat and CVE without publishing the chat ID.
    data = f"card:{chat_id}:{cve}:{message_id}".encode()
    return hmac.digest(token.encode(), data, "sha256").hex()


def deliver(state, msg, token, chat_id):
    cve = msg.get("cve")
    kind = msg.get("kind")
    card = state.get("cards", {}).get(cve, {}) if cve else {}
    edit_id = None
    history = []
    if card:
        saved = parse_time(card.get("time"))
        mid = card.get("id")
        if (mid and saved and now_utc() - saved < timedelta(days=ALERT_REPEAT_DAYS)
                and hmac.compare_digest(card.get("tag", ""), card_tag(token, chat_id, cve, mid))):
            if KIND_RANK[card["kind"]] > KIND_RANK[kind]:
                return True  # A more recent escalation superseded this queued retry.
            history = card.get("history", [])
            if kind != "kev":
                edit_id = mid
    text = msg["text"]
    if cve:
        labels = {"cve": "New CVE", "exploited": "Exploitation reported",
                  "malware": "Possible malware link", "kev": "Added to KEV"}
        date = (parse_time(msg["keys"][0][1]) or now_utc()).astimezone(IST)
        label=labels[kind]+(" · Additional sources" if msg.get("multi") else "")
        history = (history + [f"{date:%d %b %H:%M} · {label}"])[-6:]
        if history:
            text += "\n\n<b>Timeline · IST</b>\n" + esc("\n".join(history))
    message_id = send_telegram(token, chat_id, text, msg.get("buttons"),
                               edit_id=edit_id, silent=msg.get("silent", False))
    if not message_id:
        return False
    if cve:
        state.setdefault("cards", {})[cve] = {
            "id": message_id, "tag": card_tag(token, chat_id, cve, message_id),
            "kind": kind, "time": now_utc().isoformat(), "history": history,
            "level":msg.get("level"), "multi":msg.get("multi",False) or (kind=="exploited" and card.get("multi",False)),
        }
    return True



# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    nvd_key = os.environ.get("NVD_API_KEY", "").strip()
    dry_run = not (token and chat_id)
    if dry_run:
        log("DRY-RUN: Telegram settings not found, messages will be printed only")

    config = json.loads(SOURCES_FILE.read_text(encoding="utf-8"))
    policy = AlertPolicy(config)
    state = load_state()
    brand_new = not state
    state.setdefault("findings", [])
    run_id = now_utc().isoformat()
    if "last_digest" not in state:  # first digest comes at the next scheduled time, not now
        state["last_digest"] = now_utc().astimezone(IST).date().isoformat()
        state["last_digest_time"] = now_utc().isoformat(timespec="seconds")

    started = time.monotonic()

    feeds = config["feeds"]
    active = {f["name"] for f in feeds} | {"CISA KEV"}
    if (config.get("bluesky", {}).get("queries") and os.getenv("BLUESKY_HANDLE", "").strip()
            and os.getenv("BLUESKY_APP_PASSWORD", "").strip()):
        active.add("Bluesky")
    if config.get("x", {}).get("query") and os.getenv("X_BEARER_TOKEN", "").strip():
        active.add("X")
    if config.get("github", {}).get("advisory_severities"):
        active.add("GitHub Advisory Database")
    state["source_health"] = {k: v for k, v in state.get("source_health", {}).items() if k in active}
    state.setdefault("feeds_read", [])
    kev = run_source(state, "CISA KEV", check_kev, config["kev_url"], run_id) or {}
    try:
        reached = check_feeds(state, feeds, run_id)
    except Exception as err:
        reached = 0
        for feed in feeds:
            record_health(state, feed["name"], err)
    if time.monotonic() - started < SOCIAL_CUTOFF_MINUTES * 60:
        run_source(state, "Bluesky", check_bluesky, config, run_id)
        run_source(state, "X", check_x, config, run_id)
        run_source(state, "GitHub Advisory Database", check_github, config, run_id)
    else:
        log("This run is already slow: skipping Bluesky, X and GitHub until the next run")
    report_health(state, reached, len(feeds))

    nvd_budget(NVD_BUDGET_ALERTS)
    messages = instant_alerts(state, kev, run_id, nvd_key, policy=policy)
    if len(messages) > MAX_INSTANT_ALERTS_PER_RUN:
        extra = messages[MAX_INSTANT_ALERTS_PER_RUN:]
        messages = messages[:MAX_INSTANT_ALERTS_PER_RUN]
        alerted = state.setdefault("alerted", {})
        for m in extra:  # these are covered by the daily digest instead
            for key, when in m.get("keys", []):
                alerted[key] = when
        messages.append(f"…and {len(extra)} more new items this run. They'll all be in the daily digest.")

    if brand_new:
        messages = [
            "✅ <b>Threat Intel Monitor is running.</b>\n"
            f"Watching the CISA KEV catalog ({len(state.get('kev', []))} entries) and "
            f"{reached} of {len(config['feeds'])} feeds. Instant alerts arrive as things happen; "
            f"a daily digest comes at {DIGEST_TIME_IST} IST."
        ]
    elif digest_due(state):
        since = parse_time(state.get("last_digest_time")) or (now_utc() - timedelta(days=1))
        since = max(since, now_utc() - timedelta(days=1, hours=2))
        nvd_budget(NVD_BUDGET_DIGEST)
        digest=build_digest(state, kev, since, nvd_key, policy=policy)
        if now_utc().astimezone(IST).weekday()==0 and digest and isinstance(digest[-1],str) and len(digest[-1])<3900:
            digest[-1]+=f'\n\n<a href="{intel.SITE}#weekly">Read the weekly briefing</a>'
        messages += digest
        state["last_digest"] = now_utc().astimezone(IST).date().isoformat()
        state["last_digest_time"] = now_utc().isoformat(timespec="seconds")

    # Delivery. Every message goes through the outbox, which is saved before sending and after each
    # message, so a run that is cut short neither loses alerts nor sends them twice. A CVE only counts
    # as "alerted" once Telegram has accepted the message; failed messages are retried next run.
    now_iso = now_utc().isoformat(timespec="seconds")
    queue = []
    for m in state.get("outbox", []):
        if m.get("standalone") and not policy.news:
            continue
        age = now_utc() - (parse_time(m.get("queued")) or now_utc())
        if age > timedelta(hours=OUTBOX_MAX_HOURS):
            log("Dropping an undelivered message older than "
                f"{OUTBOX_MAX_HOURS} h (its finding is still in the digest)")
            continue
        queue.append(m)
    for m in messages:
        m = dict(m) if isinstance(m, dict) else {"text": m}
        m.setdefault("keys", [])
        m["queued"] = now_iso
        queue.append(m)

    state["outbox"] = list(queue)
    if not dry_run:
        save_state(state)
    sent, failed = 0, []
    for i, m in enumerate(queue):
        if dry_run:
            print("\n" + "-" * 60 + "\n" + m["text"])
            if m.get("buttons"):
                print("   " + "  ".join(f"[ {label} ]" for label, _ in m["buttons"]))
            ok = True
        else:
            ok = deliver(state, m, token, chat_id)
        if ok:
            sent += 1
            for key, when in m.get("keys", []):  # save_state() rebuilds this dict, so look it up each time
                state.setdefault("alerted", {})[key] = when
        else:
            failed.append(m)
        state["outbox"] = failed + queue[i + 1:]
        if not dry_run:
            save_state(state)
            if ok and i + 1 < len(queue):
                time.sleep(1)
    if failed:
        log(f"{len(failed)} message(s) could not be delivered; they will be retried next run")

    sources_watched = (len(active) + len(config.get("github", {}).get("commit_repos", []))
                       + (1 if config.get("github", {}).get("poc_queries") else 0))
    try:
        write_dashboard(state, kev, sources_watched)
        if not dry_run and os.getenv("TELEGRAM_COMMANDS") == "1":
            try:
                bot_commands.poll(state,json.loads((HERE/"feed.json").read_bytes()),token,chat_id,send_telegram,run_id)
            except Exception:
                log("::warning::Telegram commands unavailable. Check bot access and webhook settings.")
    except Exception as err:  # the dashboard is a nice-to-have; never let it stop alerts
        log(f"Dashboard data not written: {err}")

    # Ask the workflow to back up seen.json to the repo about once a day.
    last_backup = parse_time(state.get("last_backup"))
    if not last_backup or now_utc() - last_backup > timedelta(hours=BACKUP_EVERY_HOURS):
        state["last_backup"] = now_utc().isoformat(timespec="seconds")
        (HERE / "backup_due").write_text("1", encoding="utf-8")
    save_state(state)
    log(f"Done in {time.monotonic() - started:.0f} s. {reached}/{len(config['feeds'])} feeds read, "
        f"{len(queue)} messages, {sent} sent, {len(failed)} waiting.")


if __name__ == "__main__":
    sys.exit(main())
