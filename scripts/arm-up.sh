#!/usr/bin/env bash
# Uruchamia jeden wariant honeypota na podanym adresie wewnętrznym.
# Użycie: scripts/arm-up.sh baseline|hybrid ADRES [--reset], gdzie --reset usuwa dane wariantu.
set -euo pipefail
cd "$(dirname "$0")/.."
V="${1:?wariant: baseline albo hybrid}"; IP="${2:?adres wewnetrzny, np. 10.0.0.4}"; RESET="${3:-}"
case "$V" in
  baseline) ENVS=(--env-file persona.env --env-file common.env --env-file baseline.env) ;;
  hybrid)   ENVS=(--env-file persona.env --env-file common.env --env-file llm.env
                  -e COWRIE_LLM_HOST=http://172.30.0.10:8080 -e COWRIE_LLM_API_KEY=proxy) ;;
  *) echo "nieznany wariant: $V"; exit 1 ;;
esac
NAME="cowrie-$V"; VOL="cowrie-$V-var"
if [ "$RESET" = "--reset" ]; then docker rm -f "$NAME" 2>/dev/null || true; docker volume rm "$VOL" 2>/dev/null || true; fi
docker volume create "$VOL" >/dev/null
docker rm -f "$NAME" 2>/dev/null || true
docker run -d --name "$NAME" --restart unless-stopped --network honeynet \
  -p "$IP:22:2222" -p "$IP:23:2223" -p "$IP:2323:2223" \
  "${ENVS[@]}" \
  -v "$PWD/persona:/persona:ro" -v "$VOL:/cowrie/cowrie-git/var" \
  --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp \
  --memory 512m --pids-limit 256 --log-opt max-size=10m --log-opt max-file=3 \
  cowrie-local
