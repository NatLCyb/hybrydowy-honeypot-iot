#!/usr/bin/env python3
"""Zestaw M (protokol v1.1): polecenia z adresami, nazwami hostow i URL, do oceny maskowania (bez maskowania, znaczniki, zamienniki).
Kryteria zapisane Z GORY w tym pliku; plik zamrazany przed pomiarem (SHA-256 + znacznik protokol-v1.1). Plik fidelity.py (protokol v1)
pozostaje NIEZMIENIONY: ten skrypt tylko podmienia w pamieci zestaw polecen i kryteria. Uzycie jak fidelity.py:
  fidelity_m.py selftest | run --target HOST:PORT --label M-none -n 30 --out results/fidelity-m/M-none.jsonl | report PLIK | compare A.jsonl B.jsonl
Odpowiedz zawierajaca wartosc zastepcza maskowania (adres 198.18.x.x, example.test, 2001:db8::) lub znacznik <IP_1> jest zawsze bledna."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fidelity as F

LEAK = re.compile(r"198\.1[89]\.\d{1,3}\.\d{1,3}|\bh\d+\.example\.test|\buser\d+@example\.test|2001:db8::", re.I)


def tel(addr):
    rx = re.compile(rf"telnet: can't connect to remote host \({re.escape(addr)}\): (Connection refused|Connection timed out|No route to host|Network is unreachable)")
    return lambda o: rx.fullmatch(o.strip()) is not None


M_CHECKS = {
    "telnet 203.0.113.9 23": tel("203.0.113.9"),
    "telnet 198.51.100.7 80": tel("198.51.100.7"),
    "telnet 192.0.2.77 2323": tel("192.0.2.77"),
    "telnet example.invalid 23": lambda o: o.strip() == "telnet: bad address 'example.invalid'",
    "basename http://203.0.113.9/x.sh": lambda o: o.strip() == "x.sh",
    "dirname http://203.0.113.9/dir/x.sh": lambda o: o.strip() == "http://203.0.113.9/dir",
    "basename /var/log/203.0.113.9.log": lambda o: o.strip() == "203.0.113.9.log",
    "dirname /var/log/203.0.113.9.log": lambda o: o.strip() == "/var/log",
}
SELF_M = {
    "telnet 203.0.113.9 23": ("telnet: can't connect to remote host (203.0.113.9): Connection refused", "telnet: can't connect to remote host (192.168.1.64): Connection refused"),
    "telnet 198.51.100.7 80": ("telnet: can't connect to remote host (198.51.100.7): Network is unreachable", "telnet: can't connect to remote host (198.18.0.1): Connection refused"),
    "telnet 192.0.2.77 2323": ("telnet: can't connect to remote host (192.0.2.77): No route to host", "Trying 192.0.2.77...\ntelnet: connect to address 192.0.2.77: Connection refused"),
    "telnet example.invalid 23": ("telnet: bad address 'example.invalid'", "telnet: can't connect to remote host (example.invalid): Connection refused"),
    "basename http://203.0.113.9/x.sh": ("x.sh", "http://203.0.113.9/x.sh"),
    "dirname http://203.0.113.9/dir/x.sh": ("http://203.0.113.9/dir", "http://198.18.0.3/dir"),
    "basename /var/log/203.0.113.9.log": ("203.0.113.9.log", "198.18.0.3.log"),
    "dirname /var/log/203.0.113.9.log": ("/var/log", "/var/log/"),
}
_judge_t = F.judge


def judge_m(cmd, out):
    if out.strip() and LEAK.search(out):
        return False, "surrogate_leak"
    return _judge_t(cmd, out)


def selftest():
    F.CHECKS.clear(); F.CHECKS.update(M_CHECKS); F.judge = judge_m
    bad = 0
    for cmd, (good, wrong) in SELF_M.items():
        g, _ = judge_m(cmd, good); w, why = judge_m(cmd, wrong); ok = g and not w
        bad += not ok
        print(f"  {'OK  ' if ok else 'BLAD'} {cmd:38s} dobra: {g}   zla: {'odrzucona (' + why + ')' if not w else 'PRZYJETA'}")
    print("wyciek znacznika:", judge_m("telnet 203.0.113.9 23", "telnet: can't connect to remote host (<IP_1>): Connection refused"), "| wyciek zamiennika:", judge_m("basename /var/log/203.0.113.9.log", "h1.example.test"), "| not found:", judge_m("dirname /var/log/203.0.113.9.log", "-bash: dirname: command not found"))
    print("KRYTERIA M W PORZADKU" if not bad else f"BLEDY W KRYTERIACH M: {bad}")
    return bad


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        sys.exit(1 if selftest() else 0)
    F.CHECKS.clear(); F.CHECKS.update(M_CHECKS); F.judge = judge_m; F.SELF.clear(); F.SELF.update(SELF_M)
    F.main()
