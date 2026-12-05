#!/usr/bin/env bash
# Szybki przegląd stanu maszyny: kontenery, zasoby, logi i agent Azure Monitor.
trap "rm -rf /tmp/h-baseline /tmp/h-hybrid /tmp/h-baseline.json /tmp/h-hybrid.json" EXIT PIPE
cd "$(dirname "$0")/.."
echo "== kontenery"; docker ps --format 'table {{.Names}}\t{{.Status}}'
for c in cowrie-baseline cowrie-hybrid llm-proxy; do echo "restarty $c: $(docker inspect -f '{{.RestartCount}}' $c 2>/dev/null || echo brak)"; done
echo "== zasoby"; df -h / | tail -1; free -m | sed -n 2p
docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}'
echo "== logi wariantow (wszystkie pliki cowrie.json*, UTC) i wolumeny"
for V in baseline hybrid; do
  rm -rf "/tmp/h-$V"
  if docker cp "cowrie-$V:/cowrie/cowrie-git/var/log/cowrie" "/tmp/h-$V" >/dev/null 2>&1; then
    echo "$V: ostatnie $(tail -1 "/tmp/h-$V/cowrie.json" | grep -o '"timestamp":"[^"]*"')  plikow $(ls "/tmp/h-$V" | grep -c '^cowrie.json')  zdarzen razem $(cat /tmp/h-$V/cowrie.json* | wc -l)  logi $(du -sh "/tmp/h-$V" | cut -f1)  wolumen $(docker run --rm -v "cowrie-$V-var:/v" busybox du -sh /v | cut -f1)"
  else echo "$V: BRAK LOGU"; fi
done
echo "== posrednik: zapytan do modelu / 429 / bledy 5xx (od ostatniego startu)"
LOG=$(docker logs llm-proxy 2>&1)
echo "zapytan: $(echo "$LOG" | grep -c 'POST /v1/chat')   429: $(echo "$LOG" | grep -c '" 429 ')   5xx: $(echo "$LOG" | grep -cE '" 5[0-9][0-9] ')"
echo "== agent logow do Sentinela"; systemctl is-active azuremonitoragent
echo "== zapora (regula ACCEPT dla posrednika ma byc przed DROP)"; sudo iptables -S DOCKER-USER | head -3
