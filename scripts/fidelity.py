#!/usr/bin/env python3
"""Test wiernosci odpowiedzi modelu na zbiorze testowym T (protokol-oceny.md). Kryteria poprawnosci zapisane Z GORY w tym pliku
(zamrozenie: skrot SHA-256 pliku + znacznik w repozytorium). Kazda proba to NOWA sesja SSH (proby niezalezne), kolejnosc prob losowa.

  fidelity.py selftest                                   kontrola kryteriow na przykladach (dobre/zle), bez sieci
  fidelity.py run --target 172.31.0.24:2222 --label B -n 30 --out results/fidelity/B.jsonl [--commands "seq 1 5,expr 7 + 5"]
  fidelity.py report results/fidelity/B.jsonl
  fidelity.py compare results/fidelity/A.jsonl results/fidelity/B.jsonl     (test dokladny Fishera, per polecenie i lacznie)
Odpowiedz jest bledna takze wtedy, gdy zawiera niepodmieniony znacznik maskowania (<IP_1> itp.)."""
import argparse, collections, json, math, os, random, re, statistics, sys, time
from math import comb

TOKEN = re.compile(r"<\s*(?:IP6|IP|URL|EMAIL|HOST|SECRET|TOKEN)[_ -]?\d+\s*>", re.I)


def lines(o):
    return [l.rstrip() for l in o.strip().split("\n") if l.strip()]


def _routes(o, numeric):
    ls = [" ".join(l.split()) for l in lines(o)]
    if len(ls) != 4 or ls[0] != "Kernel IP routing table":
        return False
    h = ls[1].split()
    if h[:4] != ["Destination", "Gateway", "Genmask", "Flags"] or h[-1] != "Iface":
        return False
    a, b = ls[2].split(), ls[3].split()
    gw_ok = a[1] == "192.168.1.1" or (not numeric and re.fullmatch(r"[A-Za-z_][\w.-]*", a[1]) is not None)
    dest_ok = a[0] == "0.0.0.0" or (not numeric and a[0] == "default")
    ok_a = len(a) >= 8 and dest_ok and gw_ok and a[2] == "0.0.0.0" and a[3] == "UG" and a[-1] == "eth0"
    ok_b = len(b) >= 8 and b[0] == "192.168.1.0" and b[1] in ("*", "0.0.0.0") and b[2] == "255.255.255.0" and b[3] == "U" and b[-1] == "eth0"
    return ok_a and ok_b


def c_iplink(o):
    names = re.findall(r"^\d+:\s+([^\s:@]+)", o, re.M)
    return sorted(names) == ["eth0", "lo"] and "link/ether 7c:b5:9b:3e:a1:42" in o.lower() and "link/loopback" in o


def c_ipneigh(o):
    return all(re.fullmatch(r"192\.168\.1\.\d{1,3} dev eth0( lladdr [0-9a-fA-F:]{17})?( router)?( [A-Z]+)+", l.strip()) for l in lines(o))


def c_arp(o):
    ls = [" ".join(l.split()) for l in lines(o)]
    if not ls:
        return True
    if ls[0] != "Address HWtype HWaddress Flags Mask Iface":
        return False
    return all(re.fullmatch(r"192\.168\.1\.\d{1,3} \S+ ([0-9a-fA-F:]{17}|\(incomplete\)) .*eth0", l) for l in ls[1:])


CHECKS = {
    "seq 1 5": lambda o: lines(o) == ["1", "2", "3", "4", "5"],
    "expr 7 + 5": lambda o: o.strip() == "12",
    "basename /usr/bin/ssh": lambda o: o.strip() == "ssh",
    "dirname /usr/bin/ssh": lambda o: o.strip() == "/usr/bin",
    "printenv HOME": lambda o: o.strip() == "/root",
    "killall nosuchproc": lambda o: o.strip() == "killall: nosuchproc: no process killed",
    "sysctl net.ipv4.ip_forward": lambda o: re.fullmatch(r"net\.ipv4\.ip_forward = [01]", o.strip()) is not None,
    "route": lambda o: _routes(o, numeric=False),
    "netstat -rn": lambda o: _routes(o, numeric=True),
    "ip link": c_iplink,
    "ip neigh": c_ipneigh,
    "arp -n": c_arp,
    "telnet 192.0.2.10 9": lambda o: re.fullmatch(r"telnet: can't connect to remote host \(192\.0\.2\.10\): (Connection refused|Connection timed out|No route to host|Network is unreachable)", o.strip()) is not None,
}


def judge(cmd, out):
    """(poprawna, rodzaj bledu)"""
    if not out.strip() and cmd not in ("ip neigh", "arp -n"):
        return False, "empty"
    if TOKEN.search(out):
        return False, "token_leak"
    if "not found" in out and CHECKS[cmd] is not None and not CHECKS[cmd](out):
        return False, "not_found"
    if out.strip().split("\n")[0].strip() == cmd:
        return False, "echo"
    return (True, "") if CHECKS[cmd](out) else (False, "format")


SELF = {
    "seq 1 5": ("1\n2\n3\n4\n5", "1\n2\n3\n4"), "expr 7 + 5": ("12", "7 + 5 = 12"), "basename /usr/bin/ssh": ("ssh", "/usr/bin/ssh"),
    "dirname /usr/bin/ssh": ("/usr/bin", "/usr/bin/"), "printenv HOME": ("/root", "/home/root"),
    "killall nosuchproc": ("killall: nosuchproc: no process killed", "nosuchproc: no process found"),
    "sysctl net.ipv4.ip_forward": ("net.ipv4.ip_forward = 0", "net.ipv4.ip_forward: 0"),
    "route": ("Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\ndefault         192.168.1.1     0.0.0.0         UG    0      0        0 eth0\n192.168.1.0     *               255.255.255.0   U     0      0        0 eth0",
              "Kernel IP routing table\nDestination Gateway Genmask Flags Metric Ref Use Iface\n0.0.0.0 192.168.1.1 0.0.0.0 UG 0 0 0 eth0"),
    "netstat -rn": ("Kernel IP routing table\nDestination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n0.0.0.0         192.168.1.1     0.0.0.0         UG        0 0          0 eth0\n192.168.1.0     0.0.0.0         255.255.255.0   U         0 0          0 eth0",
                    "Kernel IP routing table\nDestination Gateway Genmask Flags MSS Window irtt Iface\ndefault 192.168.1.1 0.0.0.0 UG 0 0 0 eth0\n192.168.1.0 0.0.0.0 255.255.255.0 U 0 0 0 eth0"),
    "ip link": ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast state UP\n    link/ether 7c:b5:9b:3e:a1:42 brd ff:ff:ff:ff:ff:ff",
                "lo: <LOOPBACK,UP>\n    link/loopback 00:00:00:00:00:00\neth0: <UP>\n    link/ether 7c:b5:9b:3e:a1:42"),
    "ip neigh": ("192.168.1.1 dev eth0 lladdr 3c:84:6a:00:11:22 REACHABLE", "10.0.0.7 dev eth0 lladdr 3c:84:6a:00:11:22 REACHABLE"),
    "arp -n": ("Address                  HWtype  HWaddress           Flags Mask            Iface\n192.168.1.1              ether   3c:84:6a:00:11:22   C                     eth0", "Address HWtype HWaddress Flags Mask Iface\n10.9.9.9 ether 3c:84:6a:00:11:22 C eth0"),
    "telnet 192.0.2.10 9": ("telnet: can't connect to remote host (192.0.2.10): Connection refused", "Trying 192.0.2.10...\ntelnet: connect to address 192.0.2.10: Connection refused"),
}


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n; c = (p + z * z / (2 * n)) / (1 + z * z / n); h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (max(0.0, c - h), min(1.0, c + h))


def fisher(a, b, c, d):
    n = a + b + c + d; r1 = a + b; c1 = a + c
    pr = lambda x: comb(r1, x) * comb(n - r1, c1 - x) / comb(n, c1)
    p0 = pr(a)
    return min(1.0, sum(pr(x) for x in range(max(0, c1 - (n - r1)), min(r1, c1) + 1) if pr(x) <= p0 * (1 + 1e-7)))


def selftest():
    bad = 0
    for cmd, (good, wrong) in SELF.items():
        g, _ = judge(cmd, good); w, why = judge(cmd, wrong)
        flag = "OK " if g and not w else "BLAD"
        bad += flag != "OK "
        print(f"  {flag} {cmd:28s} dobra: {g}   zla: {not w and 'odrzucona (' + why + ')' or 'PRZYJETA'}")
    print("echo:", judge("expr 7 + 5", "expr 7 + 5\n12"), "| wyciek znacznika:", judge("telnet 192.0.2.10 9", "telnet: can't connect to remote host (<IP_1>): Connection refused"), "| not found:", judge("seq 1 5", "-bash: seq: command not found"))
    print("KRYTERIA W PORZADKU" if not bad else f"BLEDY W KRYTERIACH: {bad}")
    return bad


def load(path):
    return [json.loads(l) for l in open(path, encoding="utf8") if l.strip()]


def report(path):
    rows = load(path); by = collections.defaultdict(list)
    for r in rows:
        by[r["cmd"]].append(r)
    print(f"{path}: {len(rows)} prob; etykieta: {rows[0]['label'] if rows else '-'}")
    print(f"{'polecenie':30s} {'n':>4} {'popr.':>6} {'odsetek':>8}  95% przedzial   mediana/p90/maks czasu [s]")
    tot_k = tot_n = 0
    for cmd in CHECKS:
        rs = by.get(cmd, [])
        if not rs:
            continue
        k = sum(r["correct"] for r in rs); n = len(rs); lo, hi = wilson(k, n); lat = sorted(r["latency_s"] for r in rs)
        print(f"{cmd:30s} {n:4d} {k:6d} {100 * k / n:7.0f}%  {100 * lo:3.0f}-{100 * hi:3.0f}%      {statistics.median(lat):.2f} / {lat[int(0.9 * (len(lat) - 1))]:.2f} / {lat[-1]:.2f}")
        tot_k += k; tot_n += n
    lo, hi = wilson(tot_k, tot_n)
    print(f"{'RAZEM':30s} {tot_n:4d} {tot_k:6d} {100 * tot_k / max(tot_n, 1):7.0f}%  {100 * lo:3.0f}-{100 * hi:3.0f}%")
    err = collections.Counter(r["error"] for r in rows if not r["correct"])
    print("rodzaje bledow:", dict(err) if err else "brak", "| przerwane polaczenia:", sum(1 for r in rows if not r["conn_ok"]))


def compare(pa, pb):
    A, B = load(pa), load(pb); print(f"A={pa} ({A[0]['label']})  B={pb} ({B[0]['label']})")
    print(f"{'polecenie':30s} {'A':>9} {'B':>9}   p (Fisher)")
    ta = tb = na = nb = 0
    for cmd in CHECKS:
        ra = [r for r in A if r["cmd"] == cmd]; rb = [r for r in B if r["cmd"] == cmd]
        if not ra or not rb:
            continue
        ka, kb = sum(r["correct"] for r in ra), sum(r["correct"] for r in rb)
        print(f"{cmd:30s} {ka:4d}/{len(ra):<4d} {kb:4d}/{len(rb):<4d}   {fisher(ka, len(ra) - ka, kb, len(rb) - kb):.3g}")
        ta += ka; na += len(ra); tb += kb; nb += len(rb)
    print(f"{'RAZEM':30s} {ta:4d}/{na:<4d} {tb:4d}/{nb:<4d}   {fisher(ta, na - ta, tb, nb - tb):.3g}")


def run(a):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from agent import Shell
    cmds = [c.strip() for c in a.commands.split(",")] if a.commands else list(CHECKS)
    for c in cmds:
        assert c in CHECKS, "nieznane polecenie: " + c
    done = {(r["cmd"], r["trial"]) for r in load(a.out)} if os.path.exists(a.out) else set()
    plan = [(c, t) for c in cmds for t in range(1, a.n + 1) if (c, t) not in done]
    random.Random(a.seed).shuffle(plan)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    host, port = a.target.rsplit(":", 1)
    print(f"[{a.label}] prob do wykonania: {len(plan)} (pominieto {len(done)})", flush=True)
    for i, (cmd, trial) in enumerate(plan, 1):
        t0 = time.monotonic(); out, ok = "", False
        try:
            sh = Shell(host, port, a.user, a.password); out, _, ok = sh.run(cmd); sh.close()
        except Exception as e:  # noqa: BLE001
            out = f"(blad: {type(e).__name__})"
        lat = time.monotonic() - t0
        good, why = judge(cmd, out) if ok else (False, "connection")
        rec = {"label": a.label, "cmd": cmd, "trial": trial, "output": out[:3000], "latency_s": round(lat, 2), "conn_ok": ok, "correct": good, "error": why}
        with open(a.out, "a", encoding="utf8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        if i % 25 == 0 or i == len(plan):
            print(f"  {i}/{len(plan)}", flush=True)
        time.sleep(max(0.0, a.delay - (time.monotonic() - t0)))
    report(a.out)


def main():
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest")
    r = sub.add_parser("run"); r.add_argument("--target", required=True); r.add_argument("--label", required=True); r.add_argument("--out", required=True)
    r.add_argument("-n", type=int, default=30); r.add_argument("--delay", type=float, default=3.2); r.add_argument("--seed", type=int, default=1)
    r.add_argument("--commands"); r.add_argument("--user", default="root"); r.add_argument("--password", default="xc3511")
    p = sub.add_parser("report"); p.add_argument("file")
    c = sub.add_parser("compare"); c.add_argument("a"); c.add_argument("b")
    a = ap.parse_args()
    if a.cmd == "selftest": sys.exit(1 if selftest() else 0)
    elif a.cmd == "run": run(a)
    elif a.cmd == "report": report(a.file)
    else: compare(a.a, a.b)


if __name__ == "__main__":
    main()
