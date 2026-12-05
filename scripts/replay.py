#!/usr/bin/env python3
"""Odtwarza scenariusz poleceń na honeypocie i porównuje wyniki obu wariantów.
W scenariuszu jedno polecenie w linii, linie zaczynające się od # są pomijane.
Użycie: python3 scripts/replay.py run --host ADRES --port PORT --scenario PLIK --out WYNIK, albo compare A.json B.json"""

import argparse, json, re, sys, time

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
PROMPT = re.compile(r"\S+@\S+:\S*[#$] $")


def run(a):
    import paramiko
    cmds = [l.rstrip("\n") for l in open(a.scenario, encoding="utf8") if l.strip() and not l.startswith("#")]
    c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(a.host, a.port, a.user, a.password, look_for_keys=False, allow_agent=False, timeout=15)
    ch = c.invoke_shell(width=200, height=50)

    def read_until_prompt(limit):
        buf, t0 = "", time.time()
        while time.time() - t0 < limit:
            if ch.recv_ready():
                buf += ANSI.sub("", ch.recv(65535).decode("utf8", "replace")).replace("\r", "")
                if PROMPT.search(buf): return buf, True
            else:
                time.sleep(0.05)
        return buf, False

    read_until_prompt(10)
    out = []
    for cmd in cmds:
        t0 = time.time(); ch.send(cmd + "\n")
        buf, ok = read_until_prompt(a.timeout)
        dt_ = time.time() - t0
        lines = buf.split("\n")
        body = "\n".join(lines[1:-1]) if len(lines) > 1 else ""
        out.append({"cmd": cmd, "output": body.strip("\n"), "seconds": round(dt_, 2), "prompt_returned": ok})
        print(f"  {dt_:5.1f}s  {cmd[:70]}")
        time.sleep(a.delay)
    try: ch.send("exit\n")
    except Exception: pass
    c.close()
    json.dump({"scenario": a.scenario, "port": a.port, "results": out}, open(a.out, "w"), indent=1, ensure_ascii=False)
    print(f"zapisano {a.out} ({len(out)} polecen)")


def short(s, n=44):
    s = s.strip().split("\n")[0] if s.strip() else "(pusto)"
    return s if len(s) <= n else s[: n - 1] + "…"


def compare(a):
    A, B = (json.load(open(p))["results"] for p in (a.baseline, a.hybrid))
    nf = lambda r: "command not found" in r["output"] or "applet not found" in r["output"]
    diff = bn = hn = 0
    print(f"{'polecenie':34} {'baseline':46} {'hybryda':46} {'t[s]':>5}")
    for x, y in zip(A, B):
        same = x["output"] == y["output"]
        diff += not same; bn += nf(x); hn += nf(y)
        print(f"{x['cmd'][:33]:34} {short(x['output']):46} {short(y['output']):46} {y['seconds']:5.1f} {'=' if same else '≠'}")
    n = len(A)
    print(f"\npolecen: {n}   rozne odpowiedzi: {diff}   'not found': baseline {bn}, hybryda {hn}")
    print(f"czas odpowiedzi hybrydy: mediana {sorted(r['seconds'] for r in B)[n // 2]:.2f} s, maks {max(r['seconds'] for r in B):.2f} s")


p = argparse.ArgumentParser(); s = p.add_subparsers(dest="cmd", required=True)
r = s.add_parser("run"); r.set_defaults(f=run)
r.add_argument("--host", default="127.0.0.1"); r.add_argument("--port", type=int, required=True)
r.add_argument("--user", default="root"); r.add_argument("--password", default="xc3511")
r.add_argument("--scenario", required=True); r.add_argument("--out", required=True)
r.add_argument("--delay", type=float, default=1.5); r.add_argument("--timeout", type=float, default=30)
c = s.add_parser("compare"); c.set_defaults(f=compare); c.add_argument("baseline"); c.add_argument("hybrid")
a = p.parse_args(); a.f(a)
