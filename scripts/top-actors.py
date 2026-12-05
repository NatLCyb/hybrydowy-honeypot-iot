#!/usr/bin/env python3
"""Najaktywniejsze adresy w ostatnich godzinach i sesje na godzinę w obu wariantach.
Adresy służą tylko do analizy, w pracy podawane są sieci /24.
Użycie: python3 scripts/top-actors.py --hours 24 [--top 8]"""

import argparse, collections, datetime as dt, glob, json, os, shutil, subprocess, tempfile

ap = argparse.ArgumentParser(); ap.add_argument("--hours", type=float, default=24); ap.add_argument("--top", type=int, default=8)
ap.add_argument("--baseline-dir"); ap.add_argument("--hybrid-dir"); a = ap.parse_args()
own = {"172.30.0.1", "172.17.0.1"}
f_own = os.path.join(os.path.dirname(os.path.abspath(__file__)), "own_ips.txt")
if os.path.isfile(f_own):
    own |= {l.strip() for l in open(f_own) if l.strip() and not l.startswith("#")}
ts = lambda x: dt.datetime.fromisoformat(x.replace("Z", "+00:00"))
tmps = []


def logdir(variant, given):
    if given: return given
    d = os.path.join(tempfile.gettempdir(), f"ta-{variant}"); shutil.rmtree(d, ignore_errors=True); tmps.append(d)
    subprocess.run(["docker", "cp", f"cowrie-{variant}:/cowrie/cowrie-git/var/log/cowrie", d], check=True, stdout=subprocess.DEVNULL); return d


data = {}
try:
    for v, g in (("baseline", a.baseline_dir), ("hybrid", a.hybrid_dir)):
        ev = []
        for f in sorted(glob.glob(os.path.join(logdir(v, g), "cowrie.json*"))):
            for line in open(f, encoding="utf8", errors="replace"):
                if '"cowrie.session.connect"' in line or '"cowrie.command.input"' in line or '"cowrie.login.success"' in line:
                    try: e = json.loads(line)
                    except ValueError: continue
                    ev.append((ts(e["timestamp"]), e["eventid"], e.get("src_ip"), e.get("session"), e.get("protocol", "")))
        data[v] = ev
finally:
    for d in tmps: shutil.rmtree(d, ignore_errors=True)
end = max(t for ev in data.values() for t, *_ in ev); start = end - dt.timedelta(hours=a.hours)
print(f"okno: {start:%Y-%m-%d %H:%M} .. {end:%Y-%m-%d %H:%M} UTC ({a.hours:g} h)\n")
hourly = {v: collections.Counter() for v in data}; actors = {v: collections.defaultdict(lambda: collections.Counter()) for v in data}; tot = {}
for v, ev in data.items():
    for t, eid, ip, sid, proto in ev:
        if t < start or ip in own: continue
        if eid == "cowrie.session.connect":
            hourly[v][t.strftime("%m-%d %H:00")] += 1; actors[v][ip]["sesje"] += 1; actors[v][ip][proto or "?"] += 1
        elif eid == "cowrie.command.input": actors[v][ip]["polecenia"] += 1
        elif eid == "cowrie.login.success": actors[v][ip]["logowania"] += 1
    tot[v] = sum(c["sesje"] for c in actors[v].values())
print("== Sesje na godzine (baseline | hybryda)")
for h in sorted(set(hourly["baseline"]) | set(hourly["hybrid"])): print(f"  {h}  {hourly['baseline'][h]:6d} | {hourly['hybrid'][h]:6d}")
for v in data:
    print(f"\n== {v}: sesji {tot[v]}, adresow {len(actors[v])}; najaktywniejsze adresy (udzial w sesjach wariantu)")
    for ip, c in sorted(actors[v].items(), key=lambda kv: -kv[1]["sesje"])[:a.top]:
        print(f"  {ip:16s} sesji {c['sesje']:6d} ({100 * c['sesje'] / max(tot[v], 1):4.1f}%)  polecen {c['polecenia']:6d}  logowan {c['logowania']:5d}  ssh {c['ssh']}/telnet {c['telnet']}")
