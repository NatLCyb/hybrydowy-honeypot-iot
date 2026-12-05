#!/usr/bin/env bash
# Sesje kontrolowane na obu adresach w chmurze, wyniki w results/cloud/.
# Adresy z scripts/hosts.env albo ze zmiennych BASELINE_IP i HYBRID_IP.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p results/cloud
D=$(date -u +%F-%H%M)
for S in 02-technik-busybox 03-badacz-honeypotow; do
  python3 scripts/replay.py run --host "${BASELINE_IP:-$(. scripts/hosts.env; if [ "$BASELINE_ON" = A ]; then echo "$PUB_A"; else echo "$PUB_B"; fi)}" --port 22 --scenario scenarios/$S.txt --out results/cloud/$D-baseline-$S.json >/dev/null
  python3 scripts/replay.py run --host "${HYBRID_IP:-$(. scripts/hosts.env; if [ "$HYBRID_ON" = A ]; then echo "$PUB_A"; else echo "$PUB_B"; fi)}" --port 22 --scenario scenarios/$S.txt --out results/cloud/$D-hybrid-$S.json >/dev/null
done
python3 scripts/replay.py compare results/cloud/$D-baseline-02-technik-busybox.json results/cloud/$D-hybrid-02-technik-busybox.json | tail -3
