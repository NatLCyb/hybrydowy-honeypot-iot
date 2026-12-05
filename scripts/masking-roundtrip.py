#!/usr/bin/env python3
"""Sprawdza na poleceniach z logów, czy maskowanie jest odwracalne w obu trybach.
Użycie: python3 scripts/masking-roundtrip.py cowrie-hybrid [--sample 0.02]"""

import argparse, glob, json, os, random, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from llm_mask import Masker

ap = argparse.ArgumentParser(); ap.add_argument("container"); ap.add_argument("--sample", type=float, default=0.02); ap.add_argument("--dir")
a = ap.parse_args()
path = a.dir
if not path:
    path = os.path.join(tempfile.gettempdir(), "mrt-" + a.container); shutil.rmtree(path, ignore_errors=True)
    subprocess.run(["docker", "cp", f"{a.container}:/cowrie/cowrie-git/var/log/cowrie", path], check=True, stdout=subprocess.DEVNULL)
random.seed(1); model_cmds, sampled = [], []
try:
    for f in sorted(glob.glob(os.path.join(path, "cowrie.json*"))):
        for line in open(f, encoding="utf8", errors="replace"):
            if "cowrie.hybrid.llm_fallback" in line:
                try: e = json.loads(line)
                except ValueError: continue
                if e.get("source") in ("llm", "cache", "off") and e.get("input"): model_cmds.append(e["input"])
            elif '"cowrie.command.input"' in line and random.random() < a.sample:
                try: e = json.loads(line)
                except ValueError: continue
                if e.get("input"): sampled.append(e["input"])
finally:
    if not a.dir: shutil.rmtree(path, ignore_errors=True)
print(f"polecenia z warstwy modelu: {len(model_cmds)} (unikalnych {len(set(model_cmds))}); losowa probka polecen: {len(sampled)}")
for name, cmds in (("warstwa modelu", sorted(set(model_cmds))), ("probka", sampled)):
    for mode in ("surrogate", "token"):
        bad, changed, ex = 0, 0, []
        for c in cmds:
            m = Masker(mode=mode); mk = m.mask(c)
            if m.unmask(mk) != c: bad += 1; ex.append(("BLAD", c, mk))
            if mk != c:
                changed += 1
                if len(ex) < 3: ex.append(("zmiana", c, mk))
        print(f"  [{name} | {mode}] polecen {len(cmds)}, zmienionych przez maskowanie {changed}, NIEODWRACALNYCH {bad}")
        for kind, c, mk in ex[:3]:
            print(f"      {kind}: {c[:90]!r} -> {mk[:90]!r}")
