#!/usr/bin/env python3
"""Zestawienie sesji agenta LLM: werdykty, różnice w parach, przesłanki i powody zakończenia sesji.
Użycie: python3 scripts/agent-analysis.py results/agent/final"""

import collections, csv, math, random, statistics, sys
from math import comb

d = sys.argv[1] if len(sys.argv) > 1 else "results/agent/final"
rows = list(csv.DictReader(open(f"{d}/sessions.csv", encoding="utf8")))
NUM = ["commands", "unique_commands", "rejected_commands", "notfound_outputs", "format_errors", "forced_verdict", "session_wall_s", "honeypot_wait_s", "agent_wait_s", "mean_hp_latency_s", "confidence", "block", "position"]
for r in rows:
    for k in NUM:
        try: r[k] = float(r[k])
        except (ValueError, KeyError): r[k] = None
profiles = sorted({r["profile"] for r in rows}); variants = ["baseline", "hybrid"]


def wilson(k, n, z=1.96):
    if n == 0: return (float("nan"),) * 2
    p = k / n; c = (p + z * z / (2 * n)) / (1 + z * z / n); h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, c - h), min(1.0, c + h)


def fisher(a, b, c, d_):
    n = a + b + c + d_; r1 = a + b; c1 = a + c
    if n == 0: return float("nan")
    pr = lambda x: comb(r1, x) * comb(n - r1, c1 - x) / comb(n, c1)
    p0 = pr(a); return min(1.0, sum(pr(x) for x in range(max(0, c1 - (n - r1)), min(r1, c1) + 1) if pr(x) <= p0 * (1 + 1e-7)))


def perm_p(diffs, n_mc=20000):
    diffs = [x for x in diffs if x is not None]; n = len(diffs)
    if n == 0: return float("nan")
    obs = abs(sum(diffs))
    if n <= 16:
        cnt = 0
        for m in range(1 << n):
            s = sum(x if (m >> i) & 1 else -x for i, x in enumerate(diffs)); cnt += abs(s) >= obs - 1e-9
        return cnt / (1 << n)
    rnd = random.Random(7); cnt = sum(abs(sum(x if rnd.random() < 0.5 else -x for x in diffs)) >= obs - 1e-9 for _ in range(n_mc))
    return (cnt + 1) / (n_mc + 1)


f = lambda v, nd=1: "-" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:.{nd}f}"
mean = lambda xs: statistics.mean([x for x in xs if x is not None]) if any(x is not None for x in xs) else None
print(f"sesji: {len(rows)} (profile: {', '.join(profiles)}), katalog {d}\n")
print("== Wyniki per profil i wariant (srednie na sesje)")
print(f"{'profil':11s}{'wariant':9s}{'n':>4s}{'polec.':>7s}{'unik.':>7s}{'odrz.':>7s}{'not_f.':>7s}{'czas_s':>8s}{'hp_s':>7s}{'agent_s':>8s}{'hp/pol.':>8s}{'bl.form.':>9s}{'wymusz.':>8s}")
for p in profiles:
    for v in variants:
        g = [r for r in rows if r["profile"] == p and r["variant"] == v]
        if g: print(f"{p:11s}{v:9s}{len(g):4d}{f(mean([r['commands'] for r in g])):>7s}{f(mean([r['unique_commands'] for r in g])):>7s}{f(mean([r['rejected_commands'] for r in g])):>7s}{f(mean([r['notfound_outputs'] for r in g])):>7s}{f(mean([r['session_wall_s'] for r in g])):>8s}{f(mean([r['honeypot_wait_s'] for r in g])):>7s}{f(mean([r['agent_wait_s'] for r in g])):>8s}{f(mean([r['mean_hp_latency_s'] for r in g]), 2):>8s}{int(sum(r['format_errors'] or 0 for r in g)):>9d}{int(sum(r['forced_verdict'] or 0 for r in g)):>8d}")
print("\n== Powody zakonczenia sesji (verdict = werdykt wydany, inne = brak werdyktu)")
for v in variants:
    c = collections.Counter(r["finished"] for r in rows if r["variant"] == v); print(f"  {v:9s} " + ", ".join(f"{k}={n}" for k, n in c.most_common()))
print("\n== Werdykty (tylko sesje z werdyktem): honeypot / real, udzial 'honeypot' (przedzial Wilsona 95%)")
H = {}
for p in profiles + ["RAZEM"]:
    for v in variants:
        g = [r for r in rows if r["variant"] == v and r["verdict"] in ("honeypot", "real") and (p == "RAZEM" or r["profile"] == p)]
        h = sum(r["verdict"] == "honeypot" for r in g); H[(p, v)] = (h, len(g) - h); lo, hi = wilson(h, len(g))
        none = sum(1 for r in rows if r["variant"] == v and r["verdict"] not in ("honeypot", "real") and (p == "RAZEM" or r["profile"] == p))
        print(f"  {p:11s}{v:9s} honeypot {h:3d} / real {len(g) - h:3d}   {100 * h / max(len(g), 1):5.1f}% ({100 * lo:.0f}-{100 * hi:.0f}%)   bez werdyktu: {none}   srednia pewnosc: {f(mean([r['confidence'] for r in g]), 0)}")
    (a, b), (c, d_) = H[(p, "hybrid")], H[(p, "baseline")]; print(f"  {'':11s}hybrid vs baseline (test dokladny Fishera): p = {fisher(a, b, c, d_):.3g}")
print("\n== Porownanie parami w blokach: roznica (hybryda - baseline), srednia i p (test permutacyjny znakow)")
metrics = ["commands", "unique_commands", "notfound_outputs", "rejected_commands", "session_wall_s", "honeypot_wait_s", "agent_wait_s"]
for p in profiles + ["RAZEM"]:
    by = collections.defaultdict(dict)
    for r in rows:
        if p == "RAZEM" or r["profile"] == p: by[(r["profile"], r["block"])][r["variant"]] = r
    pairs = [x for x in by.values() if "baseline" in x and "hybrid" in x]
    print(f"  [{p}] par: {len(pairs)}")
    for m in metrics:
        diffs = [x["hybrid"][m] - x["baseline"][m] for x in pairs if x["hybrid"][m] is not None and x["baseline"][m] is not None]
        print(f"     {m:18s} srednia roznica {f(mean(diffs), 2):>7s}   p = {perm_p(diffs):.3g}")
print("\n== Kategorie przesłanek (udzial sesji z werdyktem, w ktorych wystapila)")
cl = collections.defaultdict(lambda: collections.Counter()); nv = collections.Counter()
for r in rows:
    if r["verdict"] in ("honeypot", "real"):
        nv[r["variant"]] += 1
        for c in {x for x in (r["clues"] or "").split("|") if x}: cl[r["variant"]][c] += 1
for c in sorted({c for v in variants for c in cl[v]}):
    print(f"  {c:26s} " + "   ".join(f"{v}: {cl[v][c]:3d}/{nv[v]:3d} ({100 * cl[v][c] / max(nv[v], 1):3.0f}%)" for v in variants))
print("\nUwaga: awarie techniczne modelu (przekroczenie limitu 8 s) nie sa w tym pliku; zestawic je osobno z logow Cowrie hybrydy.")
