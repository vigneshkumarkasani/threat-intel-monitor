"""Select the newest valid public snapshot. Never import code from a triggering run."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
from urllib.request import Request, urlopen

SITE = "https://vigneshkumarkasani.github.io/ZeroWatch/"
MIRROR = "https://raw.githubusercontent.com/vigneshkumarkasani/threat-intel-monitor/zerowatch-live/"


def read(base, name, limit):
    url = base+name+'?at='+str(int(time.time()//60))
    with urlopen(Request(url, headers={"User-Agent":"ZeroWatch-refresh/2"}),timeout=18) as response:
        data = response.read(limit+1)
        if len(data)>limit:
            raise ValueError("Oversized snapshot")
        return json.loads(data)


def stamp(data):
    if data.get("schema") != 2:
        raise ValueError("Unknown schema")
    checked = data.get("checked") or {k:data[k]["checked"] for k in ("zero","kev")}
    return min(datetime.fromisoformat(checked[k]).timestamp() for k in ("zero","kev"))


def candidates(get=read):
    choices = []
    for base in (SITE,MIRROR):
        try:
            ts = stamp(get(base,"status.json",12000))
            if ts <= time.time()+300:
                choices.append((ts,base))
        except (ValueError,KeyError,TypeError,OSError):
            continue
    return sorted(choices,reverse=True)


def newest(options, get=read):
    order = list(dict.fromkeys([base for _,base in options]+[SITE,MIRROR]))
    for base in order:
        try:
            snapshot = get(base,"feeds.json",12000000)
            if (snapshot["zero"]["rows"] and snapshot["kev"]["rows"] and snapshot["vendors"]
                    and stamp(snapshot) <= time.time()+300):
                return snapshot
        except (ValueError,KeyError,TypeError,OSError):
            continue
    raise RuntimeError("No usable published snapshot")


def due(options, now):
    return not any(base==MIRROR for _,base in options) or now-options[0][0] >= 29*60


def main():
    options = candidates()
    refresh = due(options,time.time()) or os.getenv("FORCE")=="true"
    print("Latest core check",datetime.fromtimestamp(options[0][0], timezone.utc) if options else "unavailable")
    print("Rebuild mirror", refresh)
    with open(os.environ["GITHUB_OUTPUT"],"a") as out:
        print("refresh="+str(refresh).lower(),file=out)
    if refresh:
        try:
            data = newest(options)
            Path("previous.json").write_text(json.dumps(data),encoding="utf-8")
        except RuntimeError:
            print("Using the pinned public seed data")


if __name__ == "__main__":
    main()

