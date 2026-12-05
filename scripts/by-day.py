#!/usr/bin/env python3
"""Zestawienie dobowe jednego wariantu: sesje, adresy, etapy ataku, próbki i godziny bez zdarzeń.
Pomija adresy z scripts/own_ips.txt.
Użycie: python3 scripts/by-day.py cowrie-hybrid [--since CZAS] albo --file KATALOG_LUB_PLIK"""

import argparse, collections, datetime as dt, glob, json, os, re, shutil, subprocess, tempfile

ap = argparse.ArgumentParser()
ap.add_argument("container", nargs="?", default="cowrie-baseline")
ap.add_argument("--file"); ap.add_argument("--since")
a = ap.parse_args()

own = {"172.30.0.1", "172.17.0.1"}
f_own = os.path.join(os.path.dirname(os.path.abspath(__file__)), "own_ips.txt")
if os.path.isfile(f_own):
    own |= {l.strip() for l in open(f_own) if l.strip() and not l.startswith("#")}

path = a.file
if not path:
    path = os.path.join(tempfile.gettempdir(), a.container + "-bd")
    shutil.rmtree(path, ignore_errors=True)
    subprocess.run(["docker", "cp", f"{a.container}:/cowrie/cowrie-git/var/log/cowrie", path], check=True, stdout=subprocess.DEVNULL)
files = sorted(glob.glob(os.path.join(path, "cowrie.json*"))) if os.path.isdir(path) else [path]

P3 = re.compile(r"chmod \d+|echo -n\S*e? '\\x|>> \.\w|wget |tftp |curl |ftpget")
P2 = re.compile(r"^(uname|cat /proc|cat /etc|ps|ls|id|whoami|free|df|mount|/bin/busybox cat)")
S1 = {"enable", "system", "shell", "sh", "linuxshell", "ping; sh"}
def etap(c):
    return 3 if P3.search(c) else 2 if P2.match(c) else 1 if (c in S1 or c.startswith("/bin/busybox ")) else 0

ts = lambda x: dt.datetime.fromisoformat(x.replace("Z", "+00:00"))
since = ts(a.since.replace(" ", "T") + ":00Z") if a.since else None
sess_proto = {}
day_sessions = collections.defaultdict(set); day_ips = collections.defaultdict(set)
day_cmd_ips = collections.defaultdict(set); stage = collections.defaultdict(int); day_sha = collections.defaultdict(set)
first_seen = {}; hours = set()
for f in files:
    for line in open(f, encoding="utf8", errors="replace"):
        try: e = json.loads(line)
        except ValueError: continue
        t = ts(e["timestamp"])
        if since and t < since: continue
        ip = e.get("src_ip")
        if ip in own: continue
        day = t.strftime("%Y-%m-%d"); hours.add(t.replace(minute=0, second=0, microsecond=0))
        ev, s = e["eventid"], e.get("session")
        if ev == "cowrie.session.connect":
            sess_proto[s] = e.get("protocol", ""); day_sessions[day].add(s); day_ips[day].add(ip)
            first_seen[ip] = min(first_seen.get(ip, day), day)
        elif ev == "cowrie.command.input":
            day_cmd_ips[day].add(ip); k = (day, ip); stage[k] = max(stage[k], etap(e.get("input", "")))
        elif ev == "cowrie.session.file_download" and e.get("shasum"):
            day_sha[day].add(e["shasum"])

days = sorted(day_sessions)
if not days: raise SystemExit("brak sesji (po odfiltrowaniu adresow wlasnych)")
print(f"{'dzien (UTC)':11} {'sesji':>6} {'adresow':>8} {'z polec.':>8} {'etap1':>6} {'etap2':>6} {'etap3':>6} {'SSH%':>5} {'nowe adr.':>9} {'uniq SHA':>8}")
for d in days:
    ssh = sum(1 for s in day_sessions[d] if sess_proto.get(s) == "ssh")
    st = [sum(1 for ip in day_ips[d] if stage.get((d, ip), 0) >= k) for k in (1, 2, 3)]
    nowe = "n/d" if d == days[0] else str(sum(1 for ip in day_ips[d] if first_seen.get(ip) == d))
    print(f"{d:11} {len(day_sessions[d]):6d} {len(day_ips[d]):8d} {len(day_cmd_ips[d]):8d} {st[0]:6d} {st[1]:6d} {st[2]:6d} {100*ssh/len(day_sessions[d]):5.0f} {nowe:>9} {len(day_sha[d]):8d}")
lo, hi = min(hours), max(hours); gaps, cur = [], None
h = lo
while h <= hi:
    if h not in hours: cur = (cur[0], h) if cur else (h, h)
    elif cur: gaps.append(cur); cur = None
    h += dt.timedelta(hours=1)
print(f"\nzakres zdarzen: {lo:%Y-%m-%d %H:00} .. {hi:%Y-%m-%d %H:00} UTC")
print("przerwy w zbieraniu (godziny bez zdarzen): " + ("brak" if not gaps else "; ".join(f"{g[0]:%m-%d %H:00}..{g[1]:%m-%d %H:00} ({int((g[1]-g[0]).total_seconds()//3600)+1} h)" for g in gaps)))
