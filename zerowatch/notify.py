"""Notify the configured Telegram chat and checkpoint acknowledged events."""
from datetime import date, datetime, timedelta, timezone
import hashlib
from html import escape
import json
import os
from pathlib import Path
import re
import subprocess
import sys

# Local helper only, loaded from the trusted checkout under isolated Python.
sys.path.insert(0,str(Path(__file__).resolve().parent))
import time
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPRedirectHandler, Request

SITE = "https://vigneshkumarkasani.github.io/ZeroWatch/"
STATE_BRANCH = "zerowatch-state"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
TOKEN = re.compile(r"[0-9]+:[A-Za-z0-9_-]+")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(url, payload=None, maximum=6_000_000):
    """Never include Telegram URLs, response bodies or credentials in errors."""
    try:
        data = json.dumps(payload).encode() if payload is not None else None
        req = Request(url, data=data, headers={"Content-Type": "application/json",
                                              "User-Agent": "ZeroWatch-alerts/1.0"})
        with build_opener(NoRedirect()).open(req, timeout=25) as response:
            raw = response.read(maximum+1)
        if len(raw) > maximum:
            raise ValueError()
        return json.loads(raw)
    except HTTPError as exc:
        raise RuntimeError(f"Remote request failed with HTTP {exc.code}") from None
    except Exception:
        raise RuntimeError("Remote request failed or returned invalid data") from None


def patch_day(value):
    if not isinstance(value, str):
        raise ValueError("Invalid patch date")
    if value and date.fromisoformat(value).isoformat() != value:
        raise ValueError("Invalid patch date")
    return value


def zero_rows(snapshot):
    feed = snapshot["zero"]
    if feed.get("error") or not feed.get("checked") or not feed.get("rows"):
        raise ValueError("Project Zero check failed or was empty. Keeping previous state.")
    rows = feed["rows"]
    for key, row in rows.items():
        if not CVE.fullmatch(key) or not all(isinstance(row.get(f),str) for f in ("vendor","product")):
            raise ValueError("Invalid public record")
        patch_day(row["patched"])
    return rows


def get_snapshot():
    import backup
    snapshot = backup.newest(backup.candidates())
    if time.time()-backup.stamp(snapshot) > 60*60 or snapshot['kev'].get('error'):
        raise RuntimeError("The public feed is overdue or incomplete. Delivery state unchanged.")
    zero_rows(snapshot)
    return snapshot


def detailed(snapshot, key):
    z = snapshot['zero']['rows'].get(key,{})
    k = snapshot['kev']['rows'].get(key,{})
    n = snapshot.get('nvd',{}).get('rows',{}).get(key,{})
    e = snapshot.get('epss',{}).get('rows',{}).get(key)
    return {**k, **z, 'ransomware':bool(k.get('ransomware')), 'patched':z.get('patched',''), 'cvss':n.get('score'),
            'epss':e[0] if e else None,
            'advisory':z.get('advisory') or next(iter(n.get('advisories',[])),'')}


def get_rows():
    snapshot = get_snapshot()
    return {k:detailed(snapshot,k) for k in zero_rows(snapshot)}


def load_state(path):
    saved = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(saved,dict) or not saved or any(not CVE.fullmatch(k) for k in saved):
        raise ValueError("Invalid delivery ledger. Refusing to replay the catalog.")
    return {key:patch_day(day) for key,day in saved.items()}


def changes(rows, seen):
    """A date correction, row reorder or temporary removal never re-announces a CVE."""
    for key, row in sorted(rows.items()):
        if key not in seen:
            yield key, "new"
        elif not seen[key] and row["patched"]:
            yield key, "patch"


def clean(value, limit=180):
    return escape(" ".join(str(value).split())[:limit])


def anchor(url, name):
    if not re.fullmatch(r'https://[a-zA-Z0-9.-]+(?:/[^\s]*)?',url or '') or len(url)>700:
        return ''
    return f'<a href="{escape(url)}">{name}</a>'


def message(key, row, event):
    title = {"new":"🔴 New zero-day listing","patch":"🟢 Patch now recorded",
             "ransom":"🟠 Ransomware use confirmed","watch":"🔔 Watchlist · Added to KEV"}[event]
    lines=[f"<b>ZeroWatch · {title}</b>",f"<code>{key}</code>",
           clean(row['vendor'],100)+" · "+clean(row['product'],110)]
    score,epss=row.get("cvss"),row.get("epss")
    if score is not None:
        severity = ("Critical" if score>=9 else "High" if score>=7 else
                    "Medium" if score>=4 else "Low" if score>0 else "None")
        lines.append(f"{severity} · CVSS {score:.1f}/10")
    if epss is not None:
        lines.append(f"EPSS {epss:.2%} · 30 days")
    if row.get("ransomware"):
        lines.append("CISA · Known ransomware use")
    if row.get("authority"):
        lines.append("Evidence · "+clean(row["authority"]))
    lines.append("Patch released "+patch_day(row["patched"]) if row["patched"] else
                 "Patch date unknown. Check the vendor advisory.")
    if row.get("fixed"):
        lines.append("Fixed releases · "+clean(row["fixed"]))
    if row.get("action"):
        lines.append(clean(row["action"],230))
    refs = [anchor(SITE+'#'+key,'ZeroWatch'),anchor(row.get("advisory"),'Advisory'),
            anchor("https://nvd.nist.gov/vuln/detail/"+key,'NVD')]
    lines.extend(("", " · ".join(filter(None,refs))))
    return "\n".join(lines)


class Telegram:
    def __init__(self):
        self.token = os.getenv("TELEGRAM_BOT_TOKEN","").strip()
        self.chat = os.getenv("TELEGRAM_CHAT_ID","").strip()
        if not TOKEN.fullmatch(self.token) or not self.chat:
            raise RuntimeError("Telegram configuration is missing or invalid")

    def call(self, method, fields):
        result = request(f"https://api.telegram.org/bot{self.token}/{method}",fields)
        if result.get("ok") is not True or not result.get("result"):
            raise RuntimeError("Telegram did not confirm the request")
        return result["result"]

    def verify(self):
        if not self.call("getMe",{}).get("is_bot"):
            raise RuntimeError("Telegram bot validation failed")
        chat = self.call("getChat",{"chat_id":self.chat})
        if not chat.get("id"):
            raise RuntimeError("Telegram chat validation failed")
        print("Telegram bot and chat confirmed without sending a test message.",flush=True)

    def send(self, text):
        result = self.call("sendMessage",{"chat_id":self.chat, "text":text, "parse_mode":"HTML",
                                         "link_preview_options":{"is_disabled":True}})
        if not result.get("message_id"):
            raise RuntimeError("Missing Telegram delivery acknowledgment")


def save(path, seen):
    path.write_text(json.dumps(seen,sort_keys=True,indent=2)+"\n",encoding="utf-8")


def checkpoint(path, seen, activity):
    save(path.with_name("activity.json"),activity)
    save(path,seen)
    def git(*args):
        subprocess.run(["git","-C",str(path.parent),*args],check=True)
    git("add","--",path.name,"activity.json")
    if subprocess.run(["git","-C",str(path.parent),"diff","--cached","--quiet"]).returncode==0:
        return
    git("-c","user.name=github-actions[bot]","-c",
        "user.email=41898282+github-actions[bot]@users.noreply.github.com",
        "commit","-m","Checkpoint ZeroWatch public feed status")
    git("push","origin","HEAD:refs/heads/"+STATE_BRANCH)


def deliver(rows, seen, send, persist, wait=time.sleep):
    if len(rows)<len(seen)*.90:
        raise ValueError("Unexpected source shrinkage. Keeping previous state.")
    pending = list(changes(rows,seen))
    print(f"Project Zero records {len(rows)}. Pending alerts {len(pending)}.",flush=True)
    for index,(key,event) in enumerate(pending):
        if index:
            wait(3.2)
        send(message(key, rows[key], event))
        # Save after each confirmed send so later failures retry only outstanding items.
        seen[key] = rows[key]["patched"]
        persist(seen)
        print(f"Confirmed {event} alert for {key}.",flush=True)
    return len(pending)


def watch_terms():
    return [w.strip().casefold() for w in re.split('[,\n]',os.getenv('ZEROWATCH_WATCHLIST',''))
            if w.strip()][:100]


def current_notices(data):
    # Store only public bulletin fingerprints, never the user's matches or watch terms.
    items={}
    for vendor, feed in data.get("vendors",{}).items():
        for row in feed['items']:
            text=' '.join([vendor,row['title'],*row['ids']])
            uid=hashlib.sha256((vendor+'\n'+row['link']+'\n'+row['date']).encode()).hexdigest()[:24]
            items[uid]=(text,vendor,row)
    return items


def digest(day, state, data):
    totals=state['totals']
    lines=[f"<b>ZeroWatch · Daily briefing</b>\n{day} · India",
           "Since the previous briefing",
           f"Zero-days added · {totals['new']}   |   Patches · {totals['patch']}",
           f"KEV additions · {totals['kev']}   |   Ransomware · {totals['ransom']}"]
    for key in state['recent'][:5]:
        row=detailed(data,key)
        lines.append(anchor(SITE+'#'+key,key)+" · "+clean(row.get("vendor",""),60))
    lines.extend(("",anchor(SITE,"Dashboard")+" · "+anchor(SITE+'#analytics','Trends')))
    return "\n".join(lines)


def cycle(data,seen,state,send,persist,now,terms,wait=time.sleep):
    rows = zero_rows(data)
    kev = data["kev"]["rows"]
    if data['kev'].get('error') or not kev or len(rows)<len(seen)*.90:
        raise ValueError("Incomplete feed. Refusing to advance delivery history.")
    if any(not CVE.fullmatch(k) for k in kev):
        raise ValueError("Invalid KEV identifier")
    notices=current_notices(data)
    known={k for k,r in kev.items() if r.get("ransomware")}
    today=now.date().isoformat()
    empty={"new":0,"patch":0,"ransom":0,"kev":0}
    if not state:
        state.update(kev=sorted(kev), ransom=sorted(known), notices=sorted(notices),
                     digest=today, totals=empty.copy(), recent=[])
        persist()
    if len(kev)<len(state["kev"])*.9:
        raise ValueError("Unexpected drop in KEV coverage")
    if data["generated"] < state.get("generation",""):
        raise ValueError("Refusing to move notification state backwards")
    if data["generated"]==state.get("generation","") and (now.hour<9 or today<=state["digest"]):
        return 0
    old_kev,old_known=set(state['kev']),set(state['ransom'])
    additions=kev.keys()-old_kev
    flagged=known-old_known
    pending=dict(changes(rows,seen))
    for k in sorted(flagged):
        pending.setdefault(k,"ransom")
    def matches(text):
        return any(t in text.casefold() for t in terms)
    for k in sorted(additions):
        r=kev[k]
        if matches(' '.join([k,r['vendor'],r['product'],r['title']])):
            pending.setdefault(k,'watch')
    count=0
    def post(text):
        nonlocal count
        if count:
            wait(3.2)
        send(text)
        count+=1
    def count_kev(keys):
        state["totals"]["kev"]+=len(keys)
        old_kev.update(keys)
        state["kev"]=sorted(old_kev)
    for k,event in pending.items():
        post(message(k,detailed(data,k),event))
        if event in ('new','patch'):
            seen[k]=rows[k]['patched']
            state['totals'][event]+=1
        if k in flagged:
            old_known.add(k)
            state['ransom']=sorted(old_known)
            state['totals']['ransom']+=1
        if k in additions:
            count_kev({k})
        if event!='watch':
            state['recent']=list(dict.fromkeys([k]+state['recent']))[:5]
        persist()
    remaining=additions-old_kev
    count_kev(remaining)
    state['recent']=list(dict.fromkeys(state['recent']+sorted(additions,reverse=True)))[:5]
    previous=set(state['notices'])
    new=sorted(notices.keys()-previous)
    alerts=[]
    for uid in new:
        text,vendor,row=notices[uid]
        if matches(text) and not set(row['ids']).intersection(pending):
            alerts.append((uid,anchor(row['link'],clean(vendor,70))+" · "+clean(row['title'],155)))
    for start in range(0,len(alerts),4):
        group=alerts[start:start+4]
        post("<b>ZeroWatch · Watchlist bulletins</b>\n\n"+"\n\n".join(t for _,t in group))
        previous.update(k for k,_ in group)
        state['notices']=sorted(previous)
        persist()
    # Preserve prior fingerprints if publishers have a temporary outage.
    state['notices']=sorted(set(notices)|previous if any(f.get('error') for f in data['vendors'].values()) else notices)
    state['generation']=data['generated']
    if now.hour>=9 and today>state["digest"]:
        post(digest(today,state,data))
        state.update(digest=today,totals=empty.copy(),recent=[])
    persist()
    return count


def main():
    if len(sys.argv)==3 and sys.argv[1]=="--baseline":
        rows=get_rows()
        path=Path(sys.argv[2])
        if path.exists():
            raise RuntimeError("Refusing to overwrite an existing delivery ledger")
        save(path,{key:row["patched"] for key,row in rows.items()})
        print(f"Seeded {len(rows)} existing records. No alerts sent.")
        return
    if len(sys.argv)!=2:
        raise RuntimeError("Supply the existing delivery ledger path")
    path=Path(sys.argv[1])
    seen=load_state(path)
    bot=Telegram()
    if os.getenv("GITHUB_EVENT_NAME") in {"push","workflow_dispatch"}:
        bot.verify()
    path2=path.with_name("activity.json")
    activity=json.loads(path2.read_bytes()) if path2.exists() else {}
    count=cycle(get_snapshot(),seen,activity,bot.send,lambda:checkpoint(path,seen,activity),
                datetime.now(timezone(timedelta(hours=5,minutes=30))),watch_terms())
    print(f"ZeroWatch delivery complete. Sent {count} alerts.")


if __name__=="__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except Exception:
        sys.exit("ZeroWatch check failed. Verify the source, state branch and workflow permissions.")
