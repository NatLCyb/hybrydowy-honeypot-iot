#!/usr/bin/env bash
# Laboratorium bez dostępu honeypotów do internetu: lab-proxy, lab-baseline, lab-hybrid i lab-agent, pamięć podręczna wyłączona.
# LAB_FID=1 dodaje kontenery warunków testu wierności, AGENT_MASK_MODE ustawia tryb maskowania lab-hybrid, a LAB_DRY=1 tylko wypisuje polecenia.
set -euo pipefail
cd "$(dirname "$0")/.."
run() { if [ -n "${LAB_DRY:-}" ]; then echo "+ $*" >&2; else "$@"; fi; }
IMG="${IMG:-cowrie-local}"; INT=hp-lab-int; EXT=hp-lab-ext
KEY=$(grep -E '^[A-Z_]*KEY=' secrets.env | head -1 | cut -d= -f2- | tr -d '\r\n "')
[ -n "$KEY" ] || { echo "brak klucza w secrets.env"; exit 1; }
[ -n "${LAB_DRY:-}" ] || "$(dirname "$0")/lab-down.sh" >/dev/null 2>&1 || true
run docker network create --internal --subnet 172.31.0.0/24 "$INT" >/dev/null
run docker network create --subnet 172.32.0.0/24 "$EXT" >/dev/null
run docker run -d --name lab-proxy --network "$EXT" -e MISTRAL_KEY="$KEY" \
  -v "$PWD/lab/proxy.conf.template:/etc/nginx/templates/default.conf.template:ro" nginxinc/nginx-unprivileged:alpine >/dev/null
run docker network connect --ip 172.31.0.10 "$INT" lab-proxy
COMMON=(--cap-drop ALL --security-opt no-new-privileges --memory 512m --pids-limit 256 --network "$INT" -v "$PWD/persona:/persona:ro" -e COWRIE_HYBRID_CACHE_SIZE=0)
run docker run -d --name lab-baseline --ip 172.31.0.21 "${COMMON[@]}" --env-file persona.env --env-file common.env --env-file baseline.env "$IMG" >/dev/null
run docker run -d --name lab-hybrid --ip 172.31.0.22 "${COMMON[@]}" --env-file persona.env --env-file common.env --env-file llm.env \
  -e COWRIE_LLM_HOST=http://172.31.0.10:8080 -e COWRIE_LLM_API_KEY=proxy -e COWRIE_HYBRID_MASK=yes -e COWRIE_HYBRID_MASK_MODE="${AGENT_MASK_MODE:-token}" "$IMG" >/dev/null
if [ -n "${LAB_FID:-}" ]; then
  fid() { run docker run -d --name "$1" --ip "$2" "${COMMON[@]}" --env-file persona.env --env-file common.env --env-file llm.env \
      -e COWRIE_LLM_HOST=http://172.31.0.10:8080 -e COWRIE_LLM_API_KEY=proxy -e COWRIE_HYBRID_HINTS="$3" -e COWRIE_HYBRID_MASK="$4" -e COWRIE_HYBRID_MASK_MODE="${5:-token}" "$IMG" >/dev/null; }
  fid lab-fa 172.31.0.23 "" yes token
  fid lab-fb 172.31.0.24 /persona/hints-T.json yes token
  fid lab-fn 172.31.0.25 /persona/hints-T.json no token
  fid lab-fs 172.31.0.26 /persona/hints-T.json yes surrogate
  fid lab-fo 172.31.0.27 "" no token
fi
run docker build -q -t lab-agent -f lab/Dockerfile.agent lab/ >/dev/null
run docker run -d --name lab-agent --network "$EXT" --user "$(id -u):$(id -g)" --env-file secrets.env -v "$PWD:/work" -w /work lab-agent >/dev/null
run docker network connect "$INT" lab-agent
sleep "${LAB_WAIT:-8}"
run docker ps --filter name=lab- --format 'table {{.Names}}\t{{.Status}}'
echo "Dalej: scripts/lab-check.sh (sprawdzenie izolacji), potem pilotaz agenta."
