"""Owner-only, bounded Telegram polling. No command bodies or watch terms in public logs."""
import base64
import hmac
from html import escape
import json
import os
import re
import time
import urllib.request

from intelligence import SITE, campaigns


def vault(token, chat):
    from cryptography.fernet import Fernet
    key=hmac.digest(token.encode(),("monitor/telegram/v1/"+chat).encode(),"sha256")
    return Fernet(base64.urlsafe_b64encode(key))


def read_private(state,token,chat):
    saved=state.get("private_commands")
    if not saved:
        return {"offset":0,"watch":[]}
    return json.loads(vault(token,chat).decrypt(saved.encode()))


def updates(token,offset):
    request=urllib.request.Request("https://api.telegram.org/bot"+token+"/getUpdates",
         data=json.dumps(dict(offset=offset,limit=50,timeout=0,allowed_updates=["message"])).encode(),
         headers={"Content-Type":"application/json"})
    with urllib.request.urlopen(request,timeout=10) as response:
        data=json.load(response)
    if not data.get("ok") or not isinstance(data.get("result"),list):
        raise ValueError("Telegram polling unavailable")
    return data["result"]


def safe(text,limit=180):
    return escape(" ".join(str(text).split())[:limit])


def answer(text,prefs,feed):
    command,_,arg=text.strip().partition(" ")
    command=command.lower().split("@")[0]
    arg=" ".join(arg.split())
    terms=prefs["watch"]
    if command in ("/start","/help"):
        return ("\U0001f6e1 <b>Threat Intel Monitor</b>\n/cve CVE-YYYY-NNNN · tracked reports\n"
                "/watch phrase · follow a product or CVE\n/unwatch phrase · remove it\n/list · your terms\n"
                "/brief · latest figures\n/weekly · seven-day report\n/sources · early coverage\n"
                "/actor name · reference campaigns\nCommands run on the next monitor check.")
    if command in ("/watch","/unwatch"):
        term=arg.casefold()
        if not 2<=len(term)<=60:
            return "Use a product name or CVE of 2 to 60 characters."
        if command=="/watch":
            if term not in terms:
                if len(terms)>=25:
                    return "At most 25 terms. Use /unwatch first."
                terms.append(term)
            return "Following future reports for <b>"+safe(term)+"</b>."
        if term in terms:
            terms.remove(term)
        return "No longer following "+safe(term)+"."
    if command in ("/list","/watchlist"):
        return "<b>Your Telegram watchlist</b>\n"+("\n".join(safe(t) for t in terms) or "Empty. Try /watch Chrome")
    if command in ("/summary","/brief","/weekly"):
        t=feed["totals"]
        lines=["<b>Threat Intel Monitor · Last 7 days</b>",
               f"{t['new_cves']} CVEs · {t['exploited']} exploitation reports by CVE",
               f"{t['kev_added']} KEV additions · {t['malware_linked']} possible malware links"]
        for r in feed["signals"][:4]:
            lines.append(safe(r["cve"])+" · "+safe(r["stage"]))
        return "\n".join(lines)+f'\n<a href="{SITE}#weekly">Weekly report and download</a>'
    if command=="/sources":
        data=feed["reliability"]
        rows=[r for r in data if r["early"]][:6]
        lines=[f"{safe(r['name'])} · {r['early']} early · {r['hours']} h median" for r in rows]
        return "<b>Lead before KEV detection · 30 days</b>\n"+("\n".join(lines) or "No measured leads yet.")+f'\n<a href="{SITE}#sources">Source reliability</a>'
    if command=="/cve":
        cve=arg.upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,12}",cve):
            return "Use /cve CVE-YYYY-NNNN"
        rows=[r for r in feed["review"] if r["cve"]==cve]
        event=next((s for s in feed["signals"] if s["cve"]==cve),None)
        if not rows and not event:
            return "No recent record here. Check the vendor for applicability."
        lines=[f"<b>{cve}</b>"]
        if event:
            lines.append(safe(event["stage"])+" · "+str(event["sources"])+" reporting sources")
        lines.extend(safe(r["source"],70)+" · "+safe(r["title"]) for r in rows[:4])
        return "\n".join(lines)+f'\n<a href="{SITE}#cve/{cve}">Review evidence</a>'
    if command=="/actor":
        refs=[r for r in campaigns() if arg and arg.casefold() in " ".join([r["actor"],r["name"],*r["software"],*r["aliases"]]).casefold()]
        return "\n".join(f'<a href="{r["url"]}">{safe(r["name"])}</a> · {safe(r["actor"])}' for r in refs[:6]) or "No reference match. Try /actor APT41"
    return None


def allowed(message,chat,admin):
    sender=message.get("from") or {}
    room=message.get("chat") or {}
    if sender.get("is_bot") or not sender.get("id") or str(room.get("id"))!=chat:
        return False
    if room.get("type")=="private":
        return str(sender["id"])==chat
    return bool(admin and str(sender["id"])==admin and room.get("type") in ("group","supergroup"))


def poll(state,feed,token,chat,send,run_id):
    admin=os.getenv("TELEGRAM_ADMIN_ID","").strip()
    if not chat.isdecimal() and not admin:
        print("::notice::Group commands are disabled until TELEGRAM_ADMIN_ID is set.")
        return
    prefs=read_private(state,token,chat)
    box=vault(token,chat)
    def save():
        state["private_commands"]=box.encrypt(json.dumps(prefs).encode()).decode()
    def post(body):
        if not send(token,chat,body):
            raise RuntimeError("Bot reply was not accepted")
    # A private match never puts a keyword or reply in the public outbox.
    terms=list(prefs["watch"])
    latest={}
    for row in state["findings"]:
        if not terms or row.get("run")!=run_id or row.get("kind")=="poc":
            continue
        c=row.get("cve")
        haystack=" ".join([c or "",row.get("title",""),row.get("summary",""),
                            state.get("nvd_cache",{}).get(c,{}).get("description","")]).casefold()
        if any(re.search(r"(?<!\w)"+re.escape(term)+r"(?!\w)",haystack) for term in terms):
            latest[c or row["link"]]=safe(c or "Report")+" · "+safe(row["title"],110)
    if latest:
        post("<b>Watchlist · "+str(len(latest))+" matches</b>\n"+"\n".join(list(latest.values())[:5])+f'\n<a href="{SITE}#changes">Review changes</a>')
    replies=0
    batch=updates(token,prefs["offset"])
    print("Telegram command polling succeeded.")
    for update in batch:
        uid=update["update_id"]
        if uid<prefs["offset"]:
            continue
        msg=update.get("message") or {}
        text=msg.get("text","")
        if (allowed(msg,chat,admin) and text.startswith("/") and
                0<=time.time()-msg.get("date",0)<3600 and not msg.get("forward_origin")):
            result=answer(text,prefs,feed)
            if result:
                if replies:
                    time.sleep(1.1)
                post(result)
                replies+=1
        prefs["offset"]=uid+1
        save()
        if replies>=8:
            break
