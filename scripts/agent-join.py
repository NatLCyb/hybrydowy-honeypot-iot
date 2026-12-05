#!/usr/bin/env python3
"""Łączy sesje agenta (sessions.csv) z logami Cowrie z laboratorium i liczy wywołania modelu oraz awarie techniczne.
Użycie: python3 scripts/agent-join.py results/agent/final/sessions.csv [--baseline-dir KATALOG --hybrid-dir KATALOG]"""

import argparse, collections, csv, datetime as dt, glob, json, os, shutil, statistics, subprocess, sys, tempfile

ap = argparse.ArgumentParser(); ap.add_argument("sessions"); ap.add_argument("--baseline-dir"); ap.add_argument("--hybrid-dir"); ap.add_argument("--tol", type=float, default=10.0)
a = ap.parse_args()
TECH = ("timeout", "empty_response", "error", "client_error", "rate_limited")
ts = lambda x: dt.datetime.fromisoformat(x.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
rows = list(csv.DictReader(open(a.sessions, encoding="utf8")))
tmps = []


def load(variant, given):
    path = given
    if not path:
        path = os.path.join(tempfile.gettempdir(), f"aj-{variant}"); shutil.rmtree(path, ignore_errors=True); tmps.append(path)
        subprocess.run(["docker", "cp", f"lab-{variant}:/cowrie/cowrie-git/var/log/cowrie", path], check=True, stdout=subprocess.DEVNULL)
    connects, events = [], collections.defaultdict(list)
    for f in sorted(glob.glob(os.path.join(path, "cowrie.json*"))):
        for line in open(f, encoding="utf8", errors="replace"):
            if '"cowrie.session.connect"' not in line and '"cowrie.command.input"' not in line and '"cowrie.hybrid.llm_fallback"' not in line:
                continue
            try: e = json.loads(line)
            except ValueError: continue
            if e["eventid"] == "cowrie.session.connect": connects.append((ts(e["timestamp"]), e["session"]))
            else: events[e["session"]].append(e)
    return connects, events


try:
    data = {v: load(v, g) for v, g in (("baseline", a.baseline_dir), ("hybrid", a.hybrid_dir))}
finally:
    for d in tmps: shutil.rmtree(d, ignore_errors=True)

out = []
for r in rows:
    connects, events = data[r["variant"]]
    end = dt.datetime.fromisoformat(r["utc"]).replace(tzinfo=dt.timezone.utc); start = end - dt.timedelta(seconds=float(r["session_wall_s"]))
    cand = sorted(((abs((t - start).total_seconds()), sid) for t, sid in connects if abs((t - start).total_seconds()) <= a.tol))
    row = {"id": r["id"], "profile": r["profile"], "variant": r["variant"], "block": r["block"], "cowrie_session": "", "match_delta_s": "", "candidates": len(cand)}
    if cand:
        delta, sid = cand[0]; ev = events.get(sid, [])
        fb = [e for e in ev if e["eventid"] == "cowrie.hybrid.llm_fallback"]
        by_src = collections.Counter(e.get("source") for e in fb); by_reason = collections.Counter(e.get("reason") for e in fb if not e.get("ok"))
        llm = [e for e in fb if e.get("source") == "llm"]
        row.update(cowrie_session=sid, match_delta_s=round(delta, 2), n_cmd=sum(1 for e in ev if e["eventid"] == "cowrie.command.input"), fb_total=len(fb),
                   **{f"src_{k}": by_src.get(k, 0) for k in ("static", "compute", "gate", "cache", "off", "llm")},
                   llm_ok=sum(1 for e in llm if e.get("ok")), tech_fail=sum(v for k, v in by_reason.items() if k in TECH),
                   **{f"fail_{k}": by_reason.get(k, 0) for k in TECH}, lat_ms_sum=sum(int(e.get("latency_ms") or 0) for e in llm), lat_ms_max=max([int(e.get("latency_ms") or 0) for e in llm] or [0]))
    out.append(row)
cols = ["id", "profile", "variant", "block", "cowrie_session", "match_delta_s", "candidates", "n_cmd", "fb_total", "src_static", "src_compute", "src_gate", "src_cache", "src_off", "src_llm",
        "llm_ok", "tech_fail"] + [f"fail_{k}" for k in TECH] + ["lat_ms_sum", "lat_ms_max"]
dest = os.path.join(os.path.dirname(os.path.abspath(a.sessions)), "agent-join.csv")
with open(dest, "w", newline="", encoding="utf8") as f:
    w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore"); w.writeheader(); w.writerows(out)
print(f"sesji agenta: {len(rows)}, dopasowanych: {sum(1 for o in out if o['cowrie_session'])}; zapisano {dest}\n")
print(f"{'profil':11s}{'wariant':9s}{'sesji':>6s}{'dop.':>5s}{'wyw.modelu':>11s}{'z awaria':>9s}{'timeout':>8s}{'empty':>6s}{'rate':>5s}{'lat_max_ms':>11s}")
for p in sorted({o["profile"] for o in out}):
    for v in ("baseline", "hybrid"):
        g = [o for o in out if o["profile"] == p and o["variant"] == v]
        m = [o for o in g if o["cowrie_session"]]
        if not g: continue
        print(f"{p:11s}{v:9s}{len(g):6d}{len(m):5d}{sum(o.get('llm_ok', 0) for o in m):11d}{sum(1 for o in m if o.get('tech_fail', 0) > 0):9d}{sum(o.get('fail_timeout', 0) for o in m):8d}"
              f"{sum(o.get('fail_empty_response', 0) for o in m):6d}{sum(o.get('fail_rate_limited', 0) for o in m):5d}{max([o.get('lat_ms_max', 0) for o in m] or [0]):11d}")
bad = [o["id"] for o in out if not o["cowrie_session"] or o["candidates"] > 1]
if bad: print("\nDo recznego sprawdzenia (brak dopasowania lub kilka kandydatow):", ", ".join(bad[:10]))
