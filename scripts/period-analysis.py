#!/usr/bin/env python3
"""Ruch według adresu i okresu po zamianie adresów oraz aktorzy obecni w obu okresach.
Użycie: python3 scripts/period-analysis.py --swap "2026-11-09 20:57" [--since CZAS --until CZAS --exclude-top N]"""

import argparse, collections, datetime as dt, glob, json, os, re, shutil, subprocess, tempfile

ap = argparse.ArgumentParser()
ap.add_argument("--swap", required=True); ap.add_argument("--since", default="2026-10-20 18:43"); ap.add_argument("--until")
ap.add_argument("--baseline-dir"); ap.add_argument("--hybrid-dir"); ap.add_argument("--top", type=int, default=8)
ap.add_argument("--exclude-top", type=int, default=0)
a = ap.parse_args()
P = lambda s: dt.datetime.fromisoformat(s.replace(" ", "T") + "+00:00" if "+" not in s and not s.endswith("Z") else s.replace("Z", "+00:00"))
swap, since = P(a.swap), P(a.since); until = P(a.until) if a.until else None
own = {"172.30.0.1", "172.17.0.1"}
f_own = os.path.join(os.path.dirname(os.path.abspath(__file__)), "own_ips.txt")
if os.path.isfile(f_own):
    own |= {l.strip() for l in open(f_own) if l.strip() and not l.startswith("#")}
P3 = re.compile(r"chmod \d+|echo -n\S*e? '\\x|>> \.\w|wget |tftp |curl |ftpget"); P2 = re.compile(r"^(uname|cat /proc|cat /etc|ps|ls|id|whoami|free|df|mount|/bin/busybox cat)")
S1 = {"enable", "system", "shell", "sh", "linuxshell", "ping; sh"}
etap = lambda c: 3 if P3.search(c) else 2 if P2.match(c) else 1 if (c in S1 or c.startswith("/bin/busybox ")) else 0
ts = lambda x: dt.datetime.fromisoformat(x.replace("Z", "+00:00"))
addr = lambda variant, period: ("A" if variant == "baseline" else "B") if period == 1 else ("B" if variant == "baseline" else "A")
net = lambda ip: (".".join(ip.split(".")[:3]) + ".x") if "." in ip else (ip.split(":")[0] + ":...")

tmps = []
def logdir(variant, given):
    if given:
        return given
    d = os.path.join(tempfile.gettempdir(), f"pa-{variant}"); shutil.rmtree(d, ignore_errors=True); tmps.append(d)
    subprocess.run(["docker", "cp", f"cowrie-{variant}:/cowrie/cowrie-git/var/log/cowrie", d], check=True, stdout=subprocess.DEVNULL)
    return d

sess = collections.defaultdict(set); ips = collections.defaultdict(set); cmd_ips = collections.defaultdict(set); st = collections.defaultdict(int)
ipsess = collections.defaultdict(collections.Counter); sess_ip = {}
last = since; proto = {}; visits = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
try:
    for variant, given in (("baseline", a.baseline_dir), ("hybrid", a.hybrid_dir)):
        for f in sorted(glob.glob(os.path.join(logdir(variant, given), "cowrie.json*"))):
            for line in open(f, encoding="utf8", errors="replace"):
                try: e = json.loads(line)
                except ValueError: continue
                t = ts(e["timestamp"]); ip = e.get("src_ip")
                if t > last: last = t
                if t < since or (until and t > until) or ip in own: continue
                per = 1 if t < swap else 2; key = (per, addr(variant, per), variant)
                if e["eventid"] == "cowrie.session.connect":
                    sess[key].add(e["session"]); ips[key].add(ip); proto[e["session"]] = e.get("protocol", ""); visits[ip][per][key[1]] += 1
                    sess_ip[e["session"]] = ip; ipsess[key][ip] += 1
                elif e["eventid"] == "cowrie.command.input":
                    cmd_ips[key].add(ip); st[(key, ip)] = max(st[(key, ip)], etap(e.get("input", "")))
finally:
    for d in tmps:
        shutil.rmtree(d, ignore_errors=True)

end = until or last
days = {1: (swap - since).total_seconds() / 86400, 2: (end - swap).total_seconds() / 86400}
rate = lambda n, per: f"{n / days[per]:.0f}" if days[per] > 0.01 else "-"
HDR = f"{'okres':>5} {'adres':>5} {'wariant':>9} {'sesji':>7} {'adresow':>8} {'z polec.':>8} {'etap3':>6} {'SSH%':>5} {'sesji/d':>8} {'adr./d':>7}"
print(f"okres 1: {since:%Y-%m-%d %H:%M} .. {swap:%Y-%m-%d %H:%M} UTC ({days[1]:.1f} d); okres 2: {swap:%Y-%m-%d %H:%M} .. {end:%Y-%m-%d %H:%M} UTC ({days[2]:.1f} d)")
print(HDR)
for key in sorted(sess):
    per, ad, var = key
    n = len(sess[key]); ssh = sum(1 for s in sess[key] if proto.get(s) == "ssh")
    e3 = sum(1 for ip in ips[key] if st.get((key, ip), 0) >= 3)
    print(f"{per:5d} {ad:>5} {var:>9} {n:7d} {len(ips[key]):8d} {len(cmd_ips[key]):8d} {e3:6d} {100 * ssh / max(n, 1):5.0f} {rate(n, per):>8} {rate(len(ips[key]), per):>7}")

if a.exclude_top > 0:
    print(f"\nBEZ {a.exclude_top} najaktywniejszych adresow w kazdej komorce (wg liczby sesji w tej komorce); ostatnia kolumna: wykluczone sieci /24 i ich sesje")
    print(HDR + "  wykluczone")
    for key in sorted(sess):
        per, ad, var = key
        top = [ip for ip, _ in ipsess[key].most_common(a.exclude_top)]; tops = set(top)
        keep = [s for s in sess[key] if sess_ip.get(s) not in tops]
        ips_k = ips[key] - tops; cmd_k = cmd_ips[key] - tops
        ssh = sum(1 for s in keep if proto.get(s) == "ssh")
        e3 = sum(1 for ip in ips_k if st.get((key, ip), 0) >= 3)
        excl = ", ".join(f"{net(ip)}:{ipsess[key][ip]}" for ip in top)
        print(f"{per:5d} {ad:>5} {var:>9} {len(keep):7d} {len(ips_k):8d} {len(cmd_k):8d} {e3:6d} {100 * ssh / max(len(keep), 1):5.0f} {rate(len(keep), per):>8} {rate(len(ips_k), per):>7}  {excl}")

both = [ip for ip, v in visits.items() if 1 in v and 2 in v]
c = collections.Counter(); heavy = []
for ip in both:
    a1, a2 = set(visits[ip][1]), set(visits[ip][2])
    if len(a1) == 2 or len(a2) == 2: c["odwiedza oba adresy w okresie 1 lub 2"] += 1
    elif a1 == a2: c["jeden adres w kazdym okresie, ten sam adres (idzie za adresem)"] += 1
    else: c["jeden adres w kazdym okresie, ten sam wariant (idzie za wariantem)"] += 1
    heavy.append((sum(visits[ip][1].values()) + sum(visits[ip][2].values()), ip))
print(f"\naktorzy obecni w obu okresach: {len(both)} (z {len(visits)} wszystkich)")
for k, v in c.most_common(): print(f"  {v:5d}  {k}")
print(f"najaktywniejsi w obu okresach (sesje: okres 1 A/B | okres 2 A/B), siec /24:")
for n, ip in sorted(heavy, reverse=True)[:a.top]:
    v1, v2 = visits[ip][1], visits[ip][2]
    print(f"  {net(ip)}  {v1['A']}/{v1['B']} | {v2['A']}/{v2['B']}")
