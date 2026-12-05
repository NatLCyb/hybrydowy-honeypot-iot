#!/usr/bin/env bash
# Sprawdza izolację laboratorium. Każdy punkt wypisuje OK albo BLAD.
ok() { echo "  OK: $*"; }; bad() { echo "  BLAD: $*"; BAD=1; }; BAD=0
echo "1) agent -> honeypoty (SSH ma odpowiadac)"
for t in baseline:172.31.0.21 hybrid:172.31.0.22 fa:172.31.0.23 fb:172.31.0.24 fn:172.31.0.25 fs:172.31.0.26 fo:172.31.0.27; do
  docker ps -q -f "name=^lab-${t%%:*}$" | grep -q . || continue
  r=$(docker exec lab-agent python3 -c "import socket; s=socket.create_connection(('${t#*:}',2222),5); print(s.recv(64).decode(errors='replace').strip())" 2>&1 | tail -1)
  case "$r" in SSH-*) ok "${t%%:*}: $r";; *) bad "${t%%:*}: $r";; esac
done
echo "2) honeypot -> internet (NIE moze byc polaczenia)"
for c in $(docker ps --format '{{.Names}}' | grep -E '^lab-(baseline|hybrid|fa|fb|fn|fs|fo)$'); do
  r=$(docker exec $c python3 -c "
import socket
try:
    socket.create_connection(('1.1.1.1',443),4); print('POLACZONO')
except Exception as e:
    print('brak polaczenia:', type(e).__name__)" 2>&1 | tail -1)
  case "$r" in POLACZONO) bad "$c MA dostep do internetu!";; brak\ polaczenia*) ok "$c: $r";; *) bad "$c: nie udalo sie sprawdzic ($r)";; esac
done
echo "3) hybryda -> posrednik (ma byc dostepny)"
r=$(docker exec lab-hybrid python3 -c "import socket; socket.create_connection(('172.31.0.10',8080),4); print('OK')" 2>&1 | tail -1)
[ "$r" = "OK" ] && ok "posrednik osiagalny" || bad "posrednik: $r"
echo "4) posrednik -> API modelu (dowolna odpowiedz HTTP oznacza polaczenie)"
r=$(docker exec lab-proxy sh -c 'wget -S -q -T 6 -O /dev/null https://api.mistral.ai/ 2>&1 | head -1' 2>&1)
case "$r" in *HTTP*) ok "$r";; *) bad "brak odpowiedzi: $r";; esac
echo "5) agent -> API modelu agenta"
r=$(docker exec lab-agent python3 -c "
import urllib.request, urllib.error
try: urllib.request.urlopen('https://api.mistral.ai/v1/models', timeout=8); print('OK')
except urllib.error.HTTPError as e: print('OK (HTTP', e.code, ')')
except Exception as e: print('BLAD', type(e).__name__)" 2>&1 | tail -1)
case "$r" in OK*) ok "$r";; *) bad "$r";; esac
[ "$BAD" = 0 ] && echo "SRODOWISKO W PORZADKU" || echo "SA BLEDY: nie uruchamiaj pilotazu, wklej wynik"
