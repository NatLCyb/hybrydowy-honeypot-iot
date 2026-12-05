#!/usr/bin/env python3
"""Tworzy persona/etc/userdb.txt ze słownika logowania Mirai z pliku scanner.c.
Dane w źródle są zakodowane XOR z bajtem 0x22, a skrót SHA-256 pobranego pliku jest sprawdzany.
Użycie: python3 scripts/make_userdb.py [plik_wyjściowy]"""

import hashlib, re, sys, urllib.request

URL = "https://raw.githubusercontent.com/jgamblin/Mirai-Source-Code/master/mirai/bot/scanner.c"
SHA256 = "15246e6dc4e95215bb57a75de06f6e4e7e399b17cf4e9d1ef7687db2214c1542"
OUT = sys.argv[1] if len(sys.argv) > 1 else "persona/etc/userdb.txt"

src = urllib.request.urlopen(URL, timeout=30).read()
if hashlib.sha256(src).hexdigest() != SHA256:
    sys.exit("BLAD: suma SHA-256 scanner.c sie nie zgadza (plik zmieniony?). Nic nie zapisano.")

KEY = 0xDE ^ 0xAD ^ 0xBE ^ 0xEF
dec = lambda s: bytes(int(h, 16) ^ KEY for h in re.findall(r"\\x([0-9A-Fa-f]{2})", s)).decode("latin1")
rx = re.compile(r'\s*add_auth_entry\("((?:\\x[0-9A-Fa-f]{2})*)",\s*"((?:\\x[0-9A-Fa-f]{2})*)",\s*(\d+)\)')

entries = []
for line in src.decode("utf8", "replace").splitlines():
    m = rx.match(line)
    if m:
        entries.append((dec(m.group(1)), dec(m.group(2))))

unique, dupes = [], []
for pair in entries:
    (dupes if pair in unique else unique).append(pair)

assert all(":" not in u and ":" not in p and not p.startswith(("!", "/")) for u, p in unique), "znak specjalny w danych"
with open(OUT, "w", encoding="ascii") as f:
    f.write("# Slownik danych logowania botnetu Mirai (scanner.c), wygenerowano scripts/make_userdb.py\n")
    for u, p in unique:
        f.write(f"{u}:x:{p}\n")
print(f"wpisow w kodzie: {len(entries)}, unikalnych par: {len(unique)}, powtorzone: {dupes}")
print(f"zapisano: {OUT}")
