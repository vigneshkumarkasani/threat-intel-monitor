"""Defensive trend summaries. Only observations in the public reporting pipeline enter here."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from statistics import median
from urllib.parse import urlsplit
import json
import re

ROOT = Path(__file__).resolve().parent
SITE = "https://vigneshkumarkasani.github.io/threat-intel-monitor/"
LEVELS = {"Low": 1, "Moderate": 2, "High": 3, "Confirmed": 4}
TECHNIQUES = {
    "T1190": ("Exploit public-facing application", "Apply vendor updates and review edge service logs."),
    "T1078": ("Valid accounts", "Review unusual sign-ins and enforce phishing-resistant MFA."),
    "T1485": ("Data destruction", "Separate backup access and test offline restoration."),
    "T1133": ("External remote services", "Restrict remote access and require multi-factor authentication."),
    "T1110": ("Brute force", "Review repeated authentication failures and enforce rate limits."),
    "T1119": ("Automated collection", "Review unexpected bulk reads and access to sensitive files."),
    "T1059": ("Command and scripting interpreter", "Review script execution logs and restrict unnecessary interpreters."),
    "T1005": ("Data from local system", "Limit access to sensitive local files and audit bulk reads."),
    "T1486": ("Data encrypted for impact", "Validate immutable backups and rehearse recovery."),
}


def moment(s):
    try:
        return datetime.fromisoformat(s.replace("Z","+00:00")).astimezone(timezone.utc)
    except (TypeError, ValueError, AttributeError):
        return None


def publisher(item):
    return item["source"].split(" @", 1)[0]


def check_sample(state, name, stamp, ok):
    days = state.setdefault("check_history", {})
    row = days.setdefault(stamp[:10], {}).setdefault(name,[0,0])
    row[0] += int(ok)
    row[1] += 1


@lru_cache(maxsize=1)
def reviewed():
    """Archived classifier precision by publisher. Never use this as ground truth about attacks."""
    path=ROOT / "evaluation" / "precision.jsonl"
    totals=defaultdict(lambda:[0,0])
    if path.exists():
        labels={"th":"The Hacker News","cs":"Cyber Security News","sa":"Security Affairs"}
        for line in path.read_text(encoding="utf-8").splitlines():
            r=json.loads(line)
            if r["prediction"]=="exploited":
                pair=totals[labels[r["source"]]]
                pair[1]+=1
                pair[0]+=int(r["expected"]=="exploited")
    return totals


def track(state, kev, now):
    """Retain one public record per publisher, CVE and report link for thirty days."""
    cutoff=(now-timedelta(days=30)).isoformat(timespec="seconds")
    history=state.get("check_history",{})
    state["check_history"]={k:v for k,v in history.items() if k>=cutoff[:10]}
    reports={}
    for f in state.get("signals",[])+state.get("findings",[]):
        if f.get("kind") not in ("kev","exploited") or not f.get("cve") or f.get("time","")<cutoff:
            continue
        # The original timestamps are the first time this installation saw the report.
        k=(f["cve"],f["kind"],f["source"],f.get("link"))
        if k not in reports or f["time"]<reports[k]["time"]:
            reports[k]={p:f.get(p) for p in ("time","kind","source","source_type","link","cve","title","direct")}
    state["signals"]=sorted(reports.values(),key=lambda f:f["time"])[-12000:]
    by_cve=defaultdict(list)
    for f in state["signals"]:
        by_cve[f["cve"]].append(f)
    return {c:summary(c,reports,kev) for c,reports in by_cve.items()}


def summary(c, reports, kev):
    claims=[r for r in reports if r["kind"]=="exploited"]
    added=next((r["time"] for r in reports if r["kind"]=="kev"),None)
    publishers, origins, headlines = set(),set(),set()
    corroborated=None
    for r in claims:
        # Require different publishers, different link hosts and different headlines.
        if not r.get("direct") or r["source_type"] in ("social","exploit"):
            continue
        try:
            domain=(urlsplit(r["link"] or "").hostname or "").removeprefix("www.")
        except ValueError:
            continue
        title=" ".join((r.get("title") or "").lower().split())
        if not domain or not title or domain in origins or title in headlines or publisher(r) in publishers:
            continue
        publishers.add(publisher(r))
        origins.add(domain)
        headlines.add(title)
        if len(origins)==2:
            corroborated=r["time"]
    level=("Listed in KEV" if c in kev or added else "KEV unavailable" if not kev else
           "Corroborated" if corroborated else "Early report")
    first=claims[0]["time"] if claims else None
    return dict(cve=c, stage=level, first=first, added=added,
                official=kev.get(c,{}).get("dateAdded"), corroborated=corroborated,
                independent=len(origins), sources=len({publisher(r) for r in claims}),
                latest=reports[-1]["time"], title=reports[-1]["title"],
                reports=[dict(time=r["time"],source=r["source"],link=r["link"],kind=r["kind"])
                         for r in (reports if len(reports)<=10 else reports[:1]+reports[-9:])])


def leaderboard(state, cases):
    counts=defaultdict(lambda:[0,0])
    for day in state.get("check_history",{}).values():
        for name,(passed,total) in day.items():
            counts[name][0]+=passed
            counts[name][1]+=total
    claims=defaultdict(lambda:defaultdict(list))
    for f in state.get("signals",[]):
        if f["kind"]=="exploited":
            claims[publisher(f)][f["cve"]].append(f["time"])
    rows=[]
    for name in sorted(set(state.get("source_health",{})) | set(claims)):
        unique=claims[name]
        volume=sum(map(len,unique.values()))
        leads=[]
        for c,times in unique.items():
            case=cases[c]
            # KEV publishes a day, not an hour. Same-day observations never earn lead credit.
            official=case.get("official")
            if not official or min(times)[:10]>=official or not case.get("added"):
                continue
            start,end=moment(min(times)),moment(case["added"])
            if start and end and end>start:
                leads.append(dict(cve=c, hours=round((end-start).total_seconds()/3600,1),
                                  first=min(times),listed=case["added"],official=official))
        good,total=counts[name]
        sample=reviewed().get(name)
        rows.append(dict(name=name,checks=total,passed=good,unique=len(unique),
                         duplicates=volume-len(unique), early=len(leads), examples=leads[:10],
                         hours=round(median(x["hours"] for x in leads),1) if leads else None,
                         precision=sample, availability=round(100*good/total,2) if total else None))
    return sorted(rows,key=lambda x:(-x["early"],-(x["hours"] or 0),-(x["availability"] or 0),x["name"]))


@lru_cache(maxsize=1)
def campaigns():
    return json.loads((ROOT/"campaigns.json").read_text(encoding="utf-8"))


def topics(recent):
    """Connect mentions to reference dossiers without asserting a new attribution."""
    matches=[]
    seen=set()
    for f in recent:
        if f.get("source_type")=="exploit":
            continue
        text=" ".join([f.get("title") or "",f.get("summary") or "",*f.get("malware",[])])
        tags=set(re.findall(r"\bT[0-9]{4}\b", text)) & TECHNIQUES.keys()
        actors=set(f.get("malware") or [])
        for dossier in campaigns():
            for term in [dossier["actor"],*dossier["aliases"],*dossier["software"]]:
                if term and term!="Unattributed" and re.search(r"(?<!\w)"+re.escape(term)+r"(?!\w)",text,re.I):
                    actors.add(term)
        if not (actors or tags) or f.get("link") in seen:
            continue
        seen.add(f.get("link"))
        matches.append(dict(title=f["title"][:200],time=f["time"],source=f["source"],
                            link=f.get("link"),mentions=sorted(actors),techniques=sorted(tags)))
    return matches[:80]


def package_info(advisory):
    out=[]
    for issue in advisory.get("vulnerabilities") or []:
        p=issue.get("package") or {}
        if p.get("name"):
            out.append(dict(name=p["name"][:128],ecosystem=p.get("ecosystem"),
                            affected=(issue.get("vulnerable_version_range") or "")[:240],
                            fixed=(issue.get("first_patched_version") or "")[:80]))
    return out[:50]


def weekly(feed):
    totals=feed["totals"]
    lines=["# Threat Intel Monitor · Weekly briefing","", "Seven days ending "+feed["generated"][:10]+" UTC","",
           f"{totals['new_cves']} distinct CVEs · {totals['exploited']} with exploitation reports · "
           f"{totals['kev_added']} KEV additions · {totals['malware_linked']} possible malware links",
           "", "## Findings by day (India time)",""]
    lines.extend(f"- {r['day']} · {r['count']}" for r in feed["per_day"])
    for heading,kinds in [("KEV additions",["kev"]),("Exploitation reports",["exploited"]),
                          ("Possible malware associations",["malware"]),("Malware reporting",["malware_news"])]:
        lines+=["","## "+heading,""]
        items=[f for f in feed["weekly_items"] if f["kind"] in kinds]
        for r in items[:25]:
            title=re.sub(r"[^\w .,/()–-]"," ",r["title"])[:145]
            url=r.get("link") or ""
            ref=" <"+url+">" if re.fullmatch(r"https://[^\s<>]+",url) else ""
            lines.append(f"- {r['time'][:10]} · {r.get('cve') or 'Report'} · {title}{ref}")
        if not items:
            lines.append("No findings in this category.")
    lines+=["","## Lead time and source health","",
            "Thirty-day window. Hours measure the gap between local checks. Only earlier UTC dates qualify."]
    for r in feed["reliability"]:
        if r["early"] or r["passed"]!=r["checks"]:
            lines.append(f"- {r['name']} · {r['early']} early · median hours {r['hours'] if r['early'] else 'unknown'} · "
                         f"{r['passed']}/{r['checks']} checks passed")
    lines+=["","## Review priorities","",
            "Review relevant KEV additions first. Check vendor guidance against installed releases. "
            "Validate preliminary reports before assigning an incident or attributing activity.",
            "", "Each category includes up to 25 recent entries. A report alone cannot establish compromise.",
            "",SITE]
    return "\n".join(lines)+"\n"


def publish(feed, state, recent, kev, now):
    cases=track(state,kev,now)
    feed["signals"]=sorted(cases.values(),key=lambda r:r["latest"],reverse=True)
    feed["reliability"]=leaderboard(state,cases)
    feed["campaigns"]=campaigns()
    feed["techniques"]=TECHNIQUES
    feed["mentions"]=topics(recent)
    feed["packages"]=state.get("package_advisories",{})
    feed["weekly"]=weekly(feed)
    monday=(now-timedelta(days=now.weekday())).date().isoformat()
    archive=state.setdefault("weekly_editions",{})
    if now.weekday()==0 and monday not in archive:
        archive[monday]=feed["weekly"]
    state["weekly_editions"]={k:archive[k] for k in sorted(archive)[-4:]}
    feed["editions"]=state["weekly_editions"]
    feed.pop("weekly_items",None)
