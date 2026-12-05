#!/usr/bin/env bash
# Zamiana adresów wariantów. Bez --go tylko wypisuje kroki.
# Z --go usuwa kontenery (wolumeny zostają), uruchamia je na zamienionych adresach i aktualizuje scripts/hosts.env oraz dziennik zmian.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/hosts.env
GO=0; [ "${1:-}" = "--go" ] && GO=1
other() { if [ "$1" = A ]; then echo B; else echo A; fi; }
priv() { if [ "$1" = A ]; then echo "$PRIV_A"; else echo "$PRIV_B"; fi; }
pub() { if [ "$1" = A ]; then echo "$PUB_A"; else echo "$PUB_B"; fi; }
[ "$BASELINE_ON" != "$HYBRID_ON" ] || { echo "hosts.env: oba warianty na tym samym adresie"; exit 1; }
NB=$(other "$BASELINE_ON"); NH=$(other "$HYBRID_ON")
echo "teraz:        baseline na $BASELINE_ON ($(pub "$BASELINE_ON"))   hybryda na $HYBRID_ON ($(pub "$HYBRID_ON"))"
echo "po zamianie:  baseline na $NB ($(pub "$NB"))   hybryda na $NH ($(pub "$NH"))"
do_() { if [ "$GO" = 1 ]; then echo "+ $*"; "$@"; else echo "[na sucho] $*"; fi; }
do_ ssh honeypot 'docker rm -f cowrie-baseline cowrie-hybrid'
do_ ssh honeypot "cd ~/honeypot-iot && ./scripts/arm-up.sh baseline $(priv "$NB") && ./scripts/arm-up.sh hybrid $(priv "$NH")"
[ "$GO" = 1 ] && sleep 10
do_ ssh honeypot 'cd ~/honeypot-iot && ./scripts/health.sh | head -25'
if [ "$GO" = 1 ]; then
  sed -i "s/^BASELINE_ON=.*/BASELINE_ON=$NB/; s/^HYBRID_ON=.*/HYBRID_ON=$NH/" scripts/hosts.env
  echo "- $(date -u +'%F %H:%M UTC'): ZAMIANA ADRESOW: baseline z $BASELINE_ON na $NB, hybryda z $HYBRID_ON na $NH (okres 2). Obraz i konfiguracja: uzupelnic (docker inspect)." >> docs/dziennik-zmian.md
  echo "zapisano: scripts/hosts.env i docs/dziennik-zmian.md. TERAZ uzupelnij wpis w dzienniku o obraz i konfiguracje."
else
  echo "[na sucho] sed -i ... scripts/hosts.env (BASELINE_ON=$NB, HYBRID_ON=$NH) oraz wpis do docs/dziennik-zmian.md"
  echo "To byla proba na sucho. Wykonanie: scripts/swap.sh --go"
fi
