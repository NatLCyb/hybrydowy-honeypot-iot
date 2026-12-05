"""Wyniki testu wierności na zbiorze T według polecenia i warunku.
Użycie: python3 scripts/analyze_fid.py results/fidelity"""

import collections, json, os, statistics, sys
d = sys.argv[1] if len(sys.argv) > 1 else "results/fidelity"
data = {L: [json.loads(l) for l in open(f"{d}/{L}.jsonl")] for L in "ABNO" if os.path.exists(f"{d}/{L}.jsonl")}
cmds = list(dict.fromkeys(r["cmd"] for rows in data.values() for r in rows))
print("== Poprawne odpowiedzi na polecenie (k/n) i rodzaje bledow ==")
for c in cmds:
    cells = []
    for L, rows in data.items():
        rs = [r for r in rows if r["cmd"] == c]
        err = collections.Counter(r["error"] for r in rs if not r["correct"])
        cells.append(f"{L}: {sum(r['correct'] for r in rs):2d}/{len(rs)}" + (" " + ",".join(f"{k}={v}" for k, v in err.items()) if err else ""))
    print(f"{c:28s} " + " | ".join(cells))
print("\n== Wyciek znacznikow maskowania (ma byc 0 we wszystkich warunkach) ==")
for L, rows in data.items():
    print(f"  {L}: {sum(1 for r in rows if r['error'] == 'token_leak')}")
print("\n== Opoznienie calej proby [s]: mediana / p90 / maks ==")
for L, rows in data.items():
    lat = sorted(r["latency_s"] for r in rows)
    print(f"  {L}: {statistics.median(lat):.2f} / {lat[int(0.9 * (len(lat) - 1))]:.2f} / {lat[-1]:.2f}")
print("\n== Po jednym przykladzie bledu na (warunek, polecenie) ==")
for L, rows in data.items():
    seen = set()
    for r in rows:
        if not r["correct"] and r["cmd"] not in seen:
            seen.add(r["cmd"]); print(f"  [{L}] {r['cmd']}  ({r['error']}): {r['output'][:110].replace(chr(10), ' | ')!r}")
