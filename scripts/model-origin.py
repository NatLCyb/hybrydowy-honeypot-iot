#!/usr/bin/env python3
"""Zdarzenia warstw odpowiedzi według wariantu, warstwy i tego, czy adres jest własny (scripts/own_ips.txt).
Użycie: python3 scripts/model-origin.py [--detail] cowrie-hybrid cowrie-baseline"""

import collections, glob, json, os, shutil, subprocess, sys, tempfile

own = {"172.30.0.1", "172.17.0.1"}
f_own = os.path.join(os.path.dirname(os.path.abspath(__file__)), "own_ips.txt")
if os.path.isfile(f_own):
    own |= {l.strip() for l in open(f_own) if l.strip() and not l.startswith("#")}
detail = "--detail" in sys.argv
for name in [x for x in sys.argv[1:] if not x.startswith("--")] or ["cowrie-hybrid", "cowrie-baseline"]:
    path = os.path.join(tempfile.gettempdir(), name + "-origin"); shutil.rmtree(path, ignore_errors=True)
    subprocess.run(["docker", "cp", f"{name}:/cowrie/cowrie-git/var/log/cowrie", path], check=True, stdout=subprocess.DEVNULL)
    c = collections.Counter(); rows = []
    for f in sorted(glob.glob(os.path.join(path, "cowrie.json*"))):
        for line in open(f, encoding="utf8", errors="replace"):
            if "cowrie.hybrid.llm_fallback" not in line: continue
            try: e = json.loads(line)
            except ValueError: continue
            who = "wlasny" if e.get("src_ip") in own else "OBCY"
            c[(e.get("source", "?"), who)] += 1
            if detail and who == "OBCY" and e.get("source") in ("llm", "cache", "off"):
                rows.append((e.get("timestamp", "?"), e.get("src_ip", "?"), e.get("source"), e.get("reason", ""), (e.get("input") or "")[:120]))
    print(f"== {name}: zdarzenia warstw odpowiedzi (zrodlo, adres)")
    for (src, who), n in sorted(c.items(), key=lambda x: -x[1]): print(f"  {n:7d}  zrodlo={src:8s} adres={who}")
    for r in sorted(rows):
        print("   ", " | ".join(str(x) for x in r))
    llm_foreign = c.get(("llm", "OBCY"), 0)
    print(f"  => zapytania do modelu od adresow obcych: {llm_foreign}")
