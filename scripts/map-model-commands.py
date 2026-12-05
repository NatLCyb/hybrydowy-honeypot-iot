#!/usr/bin/env python3
"""Sprawdza, które polecenia z listy znanych trafiają do modelu.
Wymaga atrapy API (payload-capture.py serve) i lokalnego wariantu hybrydowego skierowanego na atrapę.
Użycie: python3 scripts/map-model-commands.py --port PORT --capture results/payload-capture.jsonl"""

import argparse, csv, json, os, re, subprocess, sys, tempfile, time

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", default="2270")
ap.add_argument("--user", default="root"); ap.add_argument("--password", default="xc3511")
ap.add_argument("--capture", default="results/payload-capture.jsonl"); ap.add_argument("--env", default="common.env")
ap.add_argument("--commands", help="lista rozdzielona przecinkami (domyslnie z KNOWN_COMMANDS w common.env)")
ap.add_argument("--delay", type=float, default=3.0); ap.add_argument("--csv", default="results/model-reachable.csv")
a = ap.parse_args()
here = os.path.dirname(os.path.abspath(__file__))

if a.commands:
    cmds = [c for c in re.split(r"[,\s]+", a.commands) if c]
else:
    val = next((l.split("=", 1)[1] for l in open(a.env, encoding="utf8") if "KNOWN_COMMANDS=" in l and not l.lstrip().startswith("#")), None)
    if val is None:
        sys.exit("nie znaleziono KNOWN_COMMANDS w " + a.env)
    cmds = [c for c in re.split(r"[,\s]+", val.strip().strip('"\'')) if c]
cmds = list(dict.fromkeys(cmds))
count = lambda: sum(1 for _ in open(a.capture, encoding="utf8")) if os.path.exists(a.capture) else 0
tmp = tempfile.mkdtemp(); rows = []
print(f"polecen do sprawdzenia: {len(cmds)}; atrapa: {a.capture}")
for i, c in enumerate(cmds):
    scen = os.path.join(tmp, f"s{i}.txt"); open(scen, "w").write(c + "\n")
    before = count()
    subprocess.run([sys.executable, os.path.join(here, "replay.py"), "run", "--host", a.host, "--port", str(a.port), "--user", a.user,
                    "--password", a.password, "--scenario", scen, "--out", os.path.join(tmp, f"o{i}.json"), "--delay", "0"],
                   check=True, stdout=subprocess.DEVNULL)
    time.sleep(0.7)
    hit = count() > before
    rows.append((c, "MODEL" if hit else "-"))
    print(f"  {c:14s} {'MODEL' if hit else '-'}", flush=True)
    time.sleep(a.delay)
os.makedirs(os.path.dirname(a.csv) or ".", exist_ok=True)
with open(a.csv, "w", newline="") as f:
    w = csv.writer(f); w.writerow(["polecenie", "trafia_do_modelu"]); w.writerows(rows)
m = [c for c, h in rows if h == "MODEL"]
print(f"\ntrafia do modelu: {len(m)} z {len(cmds)}: {', '.join(m)}\nzapisano: {a.csv}")
