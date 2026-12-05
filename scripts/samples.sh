#!/usr/bin/env bash
# Liczba zapisanych plików i ich skróty SHA-256 według wariantu. Plików nie wolno uruchamiać.
cd "$(dirname "$0")/.."
for V in baseline hybrid; do
  rm -rf "/tmp/d-$V"
  docker cp "cowrie-$V:/cowrie/cowrie-git/var/log/cowrie" "/tmp/d-$V" >/dev/null 2>&1 || { echo "$V: BRAK LOGU"; continue; }
  EV=$(cat /tmp/d-$V/cowrie.json* | grep '"eventid":"cowrie.session.file_download"' || true)
  FAILED=$(cat /tmp/d-$V/cowrie.json* | grep -c '"eventid":"cowrie.session.file_download.failed"' || true)
  echo "== $V: zapisanych plikow (zdarzen): $(echo "$EV" | grep -c .)   unikalnych SHA-256: $(echo "$EV" | grep -o '"shasum":"[a-f0-9]*"' | sort -u | wc -l)   nieudanych pobran: $FAILED"
  echo "$EV" | grep -o '"shasum":"[a-f0-9]*"' | sort | uniq -c | sort -rn | head -5
done
