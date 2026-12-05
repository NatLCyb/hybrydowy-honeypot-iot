#!/usr/bin/env python3
"""Sonda modelu: każde polecenie w nowej sesji i ocena formatu odpowiedzi (rodziny iproute, lsmod, route, ipaddr).
Adresy honeypotów czyta z scripts/hosts.env.
Użycie: python3 scripts/probe-model.py -n 6 --label NAZWA [--family lsmod]"""

import argparse, csv, json, os, random, re, statistics, subprocess, sys, tempfile, time, datetime as dt

FACTS = ("192.168.1.1", "eth0", "192.168.1.64")


def _pub(role, fallback):
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hosts.env")
    try:
        cfg = dict(l.strip().split("=", 1) for l in open(p) if "=" in l and not l.lstrip().startswith("#"))
        return cfg["PUB_" + cfg[role + "_ON"]]
    except (OSError, KeyError, ValueError):
        return fallback
FORMAT = re.compile(r"^\S+ via 192\.168\.1\.1 dev eth0\s+src 192\.168\.1\.64\b")
MODS = {"osal", "sys_drv", "vi_drv", "isp_drv", "venc_drv", "sensor_drv"}
ROUTES = {("0.0.0.0", "192.168.1.1", "0.0.0.0", "UG", "eth0"), ("192.168.1.0", "0.0.0.0", "255.255.255.0", "U", "eth0")}


def lines_of(r):
    return [l for l in r["output"].strip().split("\n") if l.strip()]


def first_line(r):
    ls = lines_of(r)
    return ls[0].strip() if ls else ""


def check_iproute(r):
    return bool(FORMAT.match(first_line(r)))


def check_lsmod(r):
    ls = lines_of(r)
    return bool(ls) and bool(re.match(r"^Module\s+Size\s+Used by", ls[0])) and {l.split()[0] for l in ls[1:]} == MODS and len(ls) - 1 == len(MODS)


def check_route(r):
    ls = [l.strip() for l in lines_of(r)]
    if len(ls) < 4 or ls[0] != "Kernel IP routing table" or ls[1].split()[:8] != "Destination Gateway Genmask Flags Metric Ref Use Iface".split():
        return False
    rows = [l.split() for l in ls[2:]]
    return len(rows) == 2 and all(len(x) >= 8 for x in rows) and {(x[0], x[1], x[2], x[3], x[-1]) for x in rows} == ROUTES


def check_ipaddr(r):
    o = r["output"]
    names = re.findall(r"^\d+:\s+([^\s:@]+)", o, re.M)
    return sorted(names) == ["eth0", "lo"] and "link/ether 7c:b5:9b:3e:a1:42" in o and "inet 192.168.1.64/24" in o and "inet 127.0.0.1/8" in o


CHECKS = {"iproute": check_iproute, "lsmod": check_lsmod, "route": check_route, "ipaddr": check_ipaddr}
FIXED = {"lsmod": "lsmod", "route": "route -n", "ipaddr": "ip addr"}
CHECK = check_iproute


def evaluate(results):
    return {
        "t": [r["seconds"] for r in results],
        "facts": sum(all(f in r["output"] for f in FACTS) for r in results),
        "format": sum(bool(CHECK(r)) for r in results),
        "echo": sum(first_line(r) == r["cmd"].strip() for r in results),
        "unreach": sum("unreachable" in r["output"].lower() for r in results),
        "nf": sum("not found" in r["output"] for r in results),
    }


def main():
    global CHECK
    ap = argparse.ArgumentParser()
    ap.add_argument("--hybrid-host", default=_pub("HYBRID", "")); ap.add_argument("--hybrid-port", default="22")
    ap.add_argument("--baseline-host", default=_pub("BASELINE", "")); ap.add_argument("--baseline-port", default="22")
    ap.add_argument("--no-baseline", action="store_true")
    ap.add_argument("--same-session", action="store_true", help="wszystkie polecenia w jednej sesji (wspolna historia)")
    ap.add_argument("--user", default="root"); ap.add_argument("--password", default="xc3511")
    ap.add_argument("-n", type=int, default=6); ap.add_argument("--delay", type=float, default=1.0)
    ap.add_argument("--label", default="cloud"); ap.add_argument("--csv", default=None)
    ap.add_argument("--family", default="iproute", choices=sorted(CHECKS))
    ap.add_argument("--dump", default=None, help="zapisz surowe odpowiedzi (JSON) do tego pliku")
    a = ap.parse_args()
    CHECK = CHECKS[a.family]

    here = os.path.dirname(os.path.abspath(__file__)); root = os.path.dirname(here)
    if a.family == "iproute":
        cmds = [f"ip route get 10.{random.randint(1,250)}.{random.randint(1,250)}.{random.randint(1,250)}" for _ in range(a.n)]
    else:
        cmds = [FIXED[a.family]] * a.n
    tmp = tempfile.mkdtemp()

    def run_scenario(host, port, lines, tag):
        scen = os.path.join(tmp, tag + ".txt"); open(scen, "w").write("\n".join(lines) + "\n")
        out = os.path.join(tmp, tag + ".json")
        subprocess.run([sys.executable, os.path.join(here, "replay.py"), "run", "--host", host, "--port", str(port),
                        "--user", a.user, "--password", a.password, "--scenario", scen, "--out", out,
                        "--delay", str(a.delay if a.same_session else 0)], check=True, stdout=subprocess.DEVNULL)
        return json.load(open(out))["results"]

    def run(host, port, tag):
        if a.same_session:
            return run_scenario(host, port, cmds, tag)
        res = []
        for i, c in enumerate(cmds):
            res += run_scenario(host, port, [c], f"{tag}{i}")
            time.sleep(a.delay)
        return res

    H = run(a.hybrid_host, a.hybrid_port, "hybrid")
    if a.dump:
        os.makedirs(os.path.dirname(a.dump) or ".", exist_ok=True)
        json.dump({"label": a.label, "family": a.family, "results": H}, open(a.dump, "w"), indent=1, ensure_ascii=False)
    m = evaluate(H); t = m["t"]; n = a.n
    p90 = sorted(t)[int(0.9 * (len(t) - 1))]
    nf_b = ""
    if not a.no_baseline:
        nf_b = evaluate(run(a.baseline_host, a.baseline_port, "baseline"))["nf"]
    mode = "jedna sesja" if a.same_session else "nowa sesja na polecenie"
    print(f"[{a.label}] {n} polecen {a.family} ({mode}), czas: mediana {statistics.median(t):.2f} s, p90 {p90:.2f} s, maks {max(t):.2f} s; "
          f"poprawny format (scisle): {m['format']}/{n}; fakty (luzne, tylko iproute): {m['facts']}/{n}; echo: {m['echo']}; "
          f"'unreachable': {m['unreach']}; 'not found': {m['nf']}" + (f"; baseline 'not found': {nf_b}/{n}" if nf_b != "" else ""))
    for r in H[:3]:
        print("  przyklad:", r["cmd"], "->", r["output"].replace("\n", " | ")[:140])
    csv_path = a.csv or os.path.join(root, "results", "probe-series.csv")
    os.makedirs(os.path.dirname(csv_path) or ".", exist_ok=True)
    new = not os.path.exists(csv_path)
    with open(csv_path, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["utc", "etykieta", "tryb", "n", "median_s", "p90_s", "max_s", "format", "fakty", "echo", "unreachable", "not_found_hybryda", "not_found_baseline"])
        w.writerow([dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M"), a.label, "same" if a.same_session else "fresh", n,
                    round(statistics.median(t), 2), round(p90, 2), max(t), m["format"], m["facts"], m["echo"], m["unreach"], m["nf"], nf_b])
    print("dopisano:", csv_path)


if __name__ == "__main__":
    main()
