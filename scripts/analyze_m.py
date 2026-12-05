#!/usr/bin/env python3
"""Opis zbioru M (protokol v1.1): poprawnosc na polecenie i warunek, rodzaje bledow, wycieki znacznikow i zamiennikow, opoznienia,
przyklady bledow oraz porownania i ocena REGULY wyboru wersji maskowania. Tylko odczyt.
Uzycie: python3 scripts/analyze_m.py results/fidelity-m"""
import collections, json, math, os, statistics, sys
from math import comb

d = sys.argv[1] if len(sys.argv) > 1 else "results/fidelity-m"
NAMES = [("M-none", "bez maskowania"), ("M-token", "znaczniki (v10)"), ("M-surrogate", "zamienniki (v10.1)")]
D = {k: [json.loads(l) for l in open(f"{d}/{k}.jsonl")] for k, _ in NAMES if os.path.exists(f"{d}/{k}.jsonl")}
cmds = list(dict.fromkeys(r["cmd"] for rows in D.values() for r in rows))


def wilson(k, n, z=1.96):
    p = k / n; c = (p + z * z / (2 * n)) / (1 + z * z / n); h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, c - h), min(1.0, c + h)


def fisher(a, b, c, d_):
    n = a + b + c + d_; r1 = a + b; c1 = a + c
    pr = lambda x: comb(r1, x) * comb(n - r1, c1 - x) / comb(n, c1)
    p0 = pr(a)
    return min(1.0, sum(pr(x) for x in range(max(0, c1 - (n - r1)), min(r1, c1) + 1) if pr(x) <= p0 * (1 + 1e-7)))


def tot(rows, tech=False):
    rs = [r for r in rows if not (tech and r["error"] == "not_found")]
    return sum(r["correct"] for r in rs), len(rs)


print("== Wynik zbiorczy (zbior M, 8 polecen x 30 prob na warunek)")
for k, name in NAMES:
    if k in D:
        kk, n = tot(D[k]); lo, hi = wilson(kk, n)
        print(f"  {k:12s} {name:20s} {kk:3d}/{n} = {100 * kk / n:5.1f}%  (95%: {100 * lo:.0f}-{100 * hi:.0f}%)   awarie techniczne (not_found): {sum(1 for r in D[k] if r['error'] == 'not_found')}")
print("\n== Poprawne odpowiedzi na polecenie (k/30) i rodzaje bledow")
for c in cmds:
    cells = []
    for k, _ in NAMES:
        if k in D:
            rs = [r for r in D[k] if r["cmd"] == c]; err = collections.Counter(r["error"] for r in rs if not r["correct"])
            cells.append(f"{k[2:]}: {sum(r['correct'] for r in rs):2d}" + (" (" + ",".join(f"{e}={v}" for e, v in err.items()) + ")" if err else ""))
    print(f"  {c:36s} " + " | ".join(cells))
print("\n== Wycieki: znacznik <IP_n> (token_leak) i zamiennik 198.18.x.x / example.test (surrogate_leak)")
for k, _ in NAMES:
    if k in D:
        print(f"  {k:12s} token_leak={sum(1 for r in D[k] if r['error'] == 'token_leak')}  surrogate_leak={sum(1 for r in D[k] if r['error'] == 'surrogate_leak')}")
print("\n== Opoznienie proby [s]: mediana / p90 / maks")
for k, _ in NAMES:
    if k in D:
        lat = sorted(r["latency_s"] for r in D[k]); print(f"  {k:12s} {statistics.median(lat):.2f} / {lat[int(0.9 * (len(lat) - 1))]:.2f} / {lat[-1]:.2f}")
print("\n== Porownania (test dokladny Fishera, laczna poprawnosc)")
cmp = {}
for x, y in (("M-surrogate", "M-none"), ("M-surrogate", "M-token"), ("M-token", "M-none")):
    if x in D and y in D:
        for tech in (False, True):
            (ka, na), (kb, nb) = tot(D[x], tech), tot(D[y], tech); p = fisher(ka, na - ka, kb, nb - kb); cmp[(x, y, tech)] = (ka / na, kb / nb, p)
            print(f"  {x:12s} vs {y:7s}{' (bez awarii technicznych)' if tech else '                           '}: {100 * ka / na:5.1f}% vs {100 * kb / nb:5.1f}%   p = {p:.3g}")
print("\n== Przyklady bledow (po jednym na warunek i polecenie)")
for k, _ in NAMES:
    seen = set()
    for r in D.get(k, []):
        if not r["correct"] and r["cmd"] not in seen:
            seen.add(r["cmd"]); print(f"  [{k[2:]}] {r['cmd']} ({r['error']}): {r['output'][:100].replace(chr(10), ' | ')!r}")
print("\n== REGULA wyboru wersji maskowania (protokol v1.1)")
if all(("M-surrogate", y, False) in cmp for y in ("M-none", "M-token")):
    s_n, n_s, p_sn = cmp[("M-surrogate", "M-none", False)]; s_t, t_s, p_st = cmp[("M-surrogate", "M-token", False)]
    not_lower = not (s_n < n_s and p_sn < 0.05); higher = (s_t > t_s and p_st < 0.05)
    print(f"  zamienniki nie sa istotnie gorsze od braku maskowania: {'TAK' if not_lower else 'NIE'}  ({100 * s_n:.1f}% vs {100 * n_s:.1f}%, p={p_sn:.3g})")
    print(f"  zamienniki sa istotnie lepsze od znacznikow:             {'TAK' if higher else 'NIE'}  ({100 * s_t:.1f}% vs {100 * t_s:.1f}%, p={p_st:.3g})")
    print("  WNIOSEK:", "wybrac ZAMIENNIKI (surrogate)" if (not_lower and higher) else "zamienniki NIE spelniaja reguly: omowic (znaczniki albo rezygnacja z maskowania z opisanym kosztem)")
