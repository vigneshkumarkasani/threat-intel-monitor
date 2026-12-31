"""Send only new ZeroWatch listings and first recorded patch dates to Telegram."""
from datetime import date
from html import escape
import json
import os
from pathlib import Path
import re
import subprocess
import sys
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


def get_rows():
    # A fresh URL avoids getting the previous deployment from a CDN cache.
    return zero_rows(request(SITE+"feeds.json?check="+str(int(time.time()//300))))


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


def message(key, row, event):
    title = "New zero-day listing" if event == "new" else "Patch now recorded"
    product = " · ".join(" ".join(row[k].split())[:100] for k in ("vendor","product"))
    status = ("Patch released " + row["patched"] + ". Verify the fix on your systems."
              if row["patched"] else "Patch date unknown. Check the vendor advisory.")
    return (f"<b>ZeroWatch · {title}</b>\n<code>{key}</code>\n"
            f"{escape(product)}\n{status}\n"
            f'<a href="{SITE}#{key}">Open record and sources</a>')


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


def checkpoint(path, seen):
    save(path,seen)
    def git(*args):
        subprocess.run(["git","-C",str(path.parent),*args],check=True)
    git("add","--",path.name)
    git("-c","user.name=github-actions[bot]","-c",
        "user.email=41898282+github-actions[bot]@users.noreply.github.com",
        "commit","-m","Record confirmed ZeroWatch alert")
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
    count=deliver(get_rows(),seen,bot.send,lambda state:checkpoint(path,state))
    print(f"ZeroWatch delivery complete. Sent {count} alerts.")


if __name__=="__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
    except Exception:
        sys.exit("ZeroWatch check failed. Verify the source, state branch and workflow permissions.")
