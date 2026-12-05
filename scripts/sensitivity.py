#!/usr/bin/env python3
"""Analiza główna i analizy wrażliwości testu wierności: bez awarii technicznych oraz bez poleceń arp -n i ip neigh.
Użycie: python3 scripts/sensitivity.py results/fidelity"""

import collections, json, math, os, sys
from math import comb

d = sys.argv[1] if len(sys.argv) > 1 else "results/fidelity"
D = {L: [json.loads(l) for l in open(f"{d}/{L}.jsonl")] for L in "ABN" if os.path.exists(f"{d}/{L}.jsonl")}
MISMATCH = {"arp -n", "ip neigh"}


def wilson(k, n, z=1.96):
    p = k / n; c = (p + z * z / (2 * n)) / (1 + z * z / n); h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, c - h), min(1.0, c + h)


def fisher(a, b, c, d_):
    n = a + b + c + d_; r1 = a + b; c1 = a + c
    pr = lambda x: comb(r1, x) * comb(n - r1, c1 - x) / comb(n, c1)
    p0 = pr(a)
    return min(1.0, sum(pr(x) for x in range(max(0, c1 - (n - r1)), min(r1, c1) + 1) if pr(x) <= p0 * (1 + 1e-7)))


def sel(rows, tech, mism):
    return [r for r in rows if not (tech and r["error"] == "not_found") and not (mism and r["cmd"] in MISMATCH)]


for name, tech, mism in (("GLOWNA", False, False), ("S1 bez awarii technicznych", True, False), ("S2 bez arp -n i ip neigh", False, True), ("S3 bez awarii i bez arp -n, ip neigh", True, True)):
    print(f"\n== {name}")
    ks = {}
    for L, rows in D.items():
        rs = sel(rows, tech, mism); k = sum(r["correct"] for r in rs); n = len(rs); lo, hi = wilson(k, n); ks[L] = (k, n)
        print(f"  {L}: {k}/{n} = {100 * k / n:.1f}%  (95%: {100 * lo:.0f}-{100 * hi:.0f}%)")
    for x, y in (("A", "B"), ("B", "N")):
        if x in ks and y in ks:
            (ka, na), (kb, nb) = ks[x], ks[y]
            print(f"  {x} vs {y}: p (Fisher) = {fisher(ka, na - ka, kb, nb - kb):.3g}")
print("\n== Rozklad odpowiedzi na telnet 192.0.2.10 9 (pierwsza linia, 90 znakow) ==")
for L, rows in D.items():
    c = collections.Counter(r["output"].strip().split("\n")[0][:90] for r in rows if r["cmd"].startswith("telnet"))
    print(f"  [{L}] " + "; ".join(f"{v}x {k!r}" for k, v in c.most_common(5)))
