#!/usr/bin/env python3
"""Podsumowanie sesji jednego wariantu: klasy sesji i etapy ataku liczone na adres.
Pomija adresy z scripts/own_ips.txt i bramę Dockera.
Użycie: python3 scripts/summary.py [kontener] [--file PLIK] [--since CZAS] [--exclude ADRES ...]"""

import argparse, collections, datetime as dt, glob, json, os, re, shutil, statistics, subprocess, sys, tempfile

ap = argparse.ArgumentParser()
ap.add_argument("container", nargs="?", default="cowrie-baseline")
ap.add_argument("--file"); ap.add_argument("--agg24", action="store_true"); ap.add_argument("--since"); ap.add_argument("--exclude", nargs="*", default=[])
a = ap.parse_args()

own = {"172.30.0.1", "172.17.0.1"} | set(a.exclude)
f_own = os.path.join(os.path.dirname(os.path.abspath(__file__)), "own_ips.txt")
if os.path.isfile(f_own):
    own |= {l.strip() for l in open(f_own) if l.strip() and not l.startswith("#")}

path = a.file
if not path:
    path = os.path.join(tempfile.gettempdir(), a.container + "-logs")
    shutil.rmtree(path, ignore_errors=True)
    subprocess.run(["docker", "cp", f"{a.container}:/cowrie/cowrie-git/var/log/cowrie", path],
                   check=True, stdout=subprocess.DEVNULL)
files = sorted(glob.glob(os.path.join(path, "cowrie.json*"))) if os.path.isdir(path) else [path]
grp = (lambda x: ".".join(x.split(".")[:3]) + ".0/24" if a.agg24 and x.count(".") == 3 else x)
def all_lines():
    for f in files:
        with open(f, encoding="utf8", errors="replace") as fh:
            yield from fh

ts = lambda x: dt.datetime.fromisoformat(x.replace("Z", "+00:00"))
S = collections.defaultdict(lambda: {"ip": "", "t": None, "proto": "", "login": None, "cmds": [], "dur": None,
                                     "fail": 0, "last": None, "layers": []})
failed_ips = collections.defaultdict(set)
since = a.since.replace(" ", "T") if a.since else None
for line in all_lines():
    try: e = json.loads(line)
    except ValueError: continue
    if since and e.get("timestamp", "") < since: continue
    s = e.get("session")
    if not s or e.get("src_ip") in own: continue
    ev, d = e["eventid"], S[s]
    d["ip"] = grp(e.get("src_ip", d["ip"]))
    if ev == "cowrie.session.connect": d["t"], d["proto"] = ts(e["timestamp"]), e.get("protocol", "")
    elif ev == "cowrie.login.success": d["login"] = (e.get("username"), e.get("password"))
    elif ev == "cowrie.login.failed": d["fail"] += 1
    elif ev == "cowrie.command.input": d["cmds"].append(e.get("input", "")); t_ = ts(e["timestamp"]); d["last"] = t_ if d["last"] is None or t_ > d["last"] else d["last"]
    elif ev == "cowrie.command.failed": failed_ips[e.get("input", "").strip()].add(d["ip"])
    elif ev == "cowrie.session.closed": d["dur"] = e.get("duration_ms", 0) / 1000
    elif ev == "cowrie.hybrid.llm_fallback": d["layers"].append((e.get("source"), e.get("reason"), e.get("input", "")))

sess = [d for d in S.values() if d["t"]]
if not sess: sys.exit("brak sesji w danych (po odfiltrowaniu adresow wlasnych)")

def klasa(d):
    if not d["login"]: return "A1" if d["fail"] else "A2"
    n = len(d["cmds"]); return "B" if n == 0 else ("C" if n <= 2 else "D")
P1 = re.compile(r"^(enable|system|shell|sh|linuxshell|ping; sh|/bin/busybox \S+)$")
P2 = re.compile(r"^(uname|cat /proc|cat /etc|ps|ls|id|whoami|free|df|mount|/bin/busybox cat)")
P3 = re.compile(r"chmod \d+|wget |tftp |curl |ftpget|echo -n\S*e? '\\x|>> \.\w|>/\S+/\.\w")
def etap(d):
    e = 0
    for c in d["cmds"]:
        e = max(e, 3 if P3.search(c) else 2 if P2.match(c) else 1 if P1.match(c) else 0)
    return e
def aktywny(d):
    return (d["last"] - d["t"]).total_seconds() if d["last"] else None

cls = collections.Counter(klasa(d) for d in sess)
ips = collections.defaultdict(list)
for d in sess: ips[d["ip"]].append(d)
sigs = {(d["ip"], tuple(d["cmds"])) for d in sess if d["cmds"]}
proto = collections.Counter(d["proto"] for d in sess)
durs = [d["dur"] for d in sess if d["dur"] is not None]
print(f"sesji: {len(sess)}   unikalnych IP: {len(ips)}   zakres: {min(d['t'] for d in sess):%Y-%m-%d %H:%M} .. {max(d['t'] for d in sess):%Y-%m-%d %H:%M} UTC   (pominieto adresow wlasnych: {len(own)}; plikow logu: {len(files)}{"; agregacja /24" if a.agg24 else ""})")
print("protokoly: " + "  ".join(f"{k}={v}" for k, v in proto.items()))
print("klasy: " + "  ".join(f"{k}={cls.get(k,0)}" for k in ["A1","A2","B","C","D"]) + "   (A1 proby logowania, A2 samo polaczenie, B logowanie bez polecen, C 1-2 polecen, D 3+ polecen)")
print(f"sesji z poleceniami: {sum(1 for d in sess if d['cmds'])}   unikalnych sygnatur (IP, polecenia): {len(sigs)}")
if durs:
    idle = sum(1 for x in durs if x >= 170)
    print(f"czas sesji: mediana {statistics.median(durs):.1f} s; {100*idle/len(durs):.0f}% sesji konczy sie przy limicie bezczynnosci (>=170 s)")
act = [aktywny(d) for d in sess if d["cmds"]]
print(f"czas do ostatniego polecenia: mediana {statistics.median(act):.1f} s, maks {max(act):.1f} s   polecen na sesje: mediana {statistics.median([len(d['cmds']) for d in sess if d['cmds']])}")
top3 = sum(sorted((len(v) for v in ips.values()), reverse=True)[:3])
print(f"3 najaktywniejsze adresy: {top3} sesji ({100*top3/len(sess):.0f}%)")
per_ip_cmds = [statistics.median([len(d['cmds']) for d in v]) for v in ips.values() if any(d['login'] for d in v)] or [0]
print(f"po adresach z udanym logowaniem (kazdy adres raz): mediana polecen na sesje {statistics.median(per_ip_cmds):.1f}")

et = collections.defaultdict(set)
for d in sess:
    for k in range(1, etap(d) + 1): et[k].add(d["ip"])
print("\n== etap ataku (liczba ROZNYCH adresow, ktore doszly co najmniej do etapu)")
for k, name in [(1, "sonda powloki"), (2, "rozpoznanie srodowiska"), (3, "proba zapisu / pobrania")]:
    print(f"  {len(et[k]):4d}  etap {k}: {name}")

def top(title, counter, n=12):
    print(f"\n== {title}")
    for k, v in counter.most_common(n): print(f"  {v:5d}  {k}")
top("adresy (sesje; klasy; protokol)", collections.Counter({f"{ip}  [{','.join(sorted(set(klasa(d) for d in v)))}] {v[0]['proto']}": len(v) for ip, v in ips.items()}))
cmd_ips = collections.defaultdict(set)
for d in sess:
    for c in set(d["cmds"]): cmd_ips[c].add(d["ip"])
top("polecenia (roznych adresow)", collections.Counter({c[:90]: len(v) for c, v in cmd_ips.items()}), 14)
creds = collections.defaultdict(set)
for d in sess:
    if d["login"]: creds[d["login"]].add(d["ip"])
top("dane logowania udane (roznych adresow)", collections.Counter({f"{u}:{p}": len(v) for (u, p), v in creds.items()}))
top("nieznane polecenia (roznych adresow)", collections.Counter({c[:90]: len(v) for c, v in failed_ips.items()}))
lay = collections.Counter((s, r) for d in sess for s, r, _ in d["layers"])
top("warstwy (zrodlo, powod)", lay)
would = collections.defaultdict(set)
for d in sess:
    for s, r, inp in d["layers"]:
        if s == "llm" or r == "llm_disabled": would[inp].add(d["ip"])
print(f"\n== polecenia dla modelu (obsluzyl albo by obsluzyl): {len(would)} roznych")
for c, v in sorted(would.items(), key=lambda x: -len(x[1]))[:12]: print(f"  {len(v):4d} adresow  {c[:90]}")
