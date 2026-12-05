#!/usr/bin/env bash
# Codzienna kontrola z komputera administratora: stan maszyny, sesje kontrolowane, sonda modelu, kopia i podsumowania.
# Użycie: ./scripts/daily.sh 2>&1 | tee ~/dane-honeypot/daily-$(date +%F).log
cd "$(dirname "$0")/.."
SINCE="${SINCE:-2026-10-20 18:43}"
echo "##### $(date -u +'%F %H:%M UTC') stan maszyny"; ssh honeypot 'cd ~/honeypot-iot && ./scripts/health.sh'
echo "##### sesje kontrolowane"; ./scripts/daily-replay.sh
echo "##### sonda modelu (chmura, nowa sesja na polecenie)"; python3 scripts/probe-model.py -n 10 --label cloud-daily
echo "##### kopia danych"; ./scripts/backup.sh
D=$(date +%F-%H%M); mkdir -p ~/dane-honeypot
for V in baseline hybrid; do
  ssh honeypot "cd ~/honeypot-iot && python3 scripts/summary.py cowrie-$V --since '$SINCE'" > ~/dane-honeypot/summary-$V-$D.txt
done
echo "##### podsumowania zapisane: ~/dane-honeypot/summary-{baseline,hybrid}-$D.txt"
for V in baseline hybrid; do echo "== $V"; sed -n '1,4p' ~/dane-honeypot/summary-$V-$D.txt; done
echo "##### sprzatanie kopii tymczasowych na maszynie"
ssh honeypot 'rm -rf /tmp/cowrie-baseline-bd /tmp/cowrie-baseline-ev /tmp/cowrie-baseline-logs /tmp/cowrie-baseline-origin /tmp/cowrie-hybrid-bd /tmp/cowrie-hybrid-ev /tmp/cowrie-hybrid-logs /tmp/cowrie-hybrid-origin /tmp/d-baseline /tmp/d-hybrid /tmp/h-baseline /tmp/h-hybrid; df -h / | tail -1'
