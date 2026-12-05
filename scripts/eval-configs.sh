#!/usr/bin/env bash
# Porównanie konfiguracji modelu lokalnie, bezpośrednio przez API. Wymaga obrazu cowrie-local i secrets.env.
# Użycie: ./scripts/eval-configs.sh, a dla wybranych konfiguracji ONLY="t01 t01-hints" ./scripts/eval-configs.sh
set -euo pipefail
cd "$(dirname "$0")/.."
N="${N:-30}"
CSV="${CSV:-results/eval-configs.csv}"
BASE="$(grep '^COWRIE_LLM_SYSTEM_PROMPT=' llm.env | cut -d= -f2-)"
P1="$BASE Never print the device facts as a list or as labelled fields; use them only inside the output that the real command would print."
P2="$P1 For the command ip route get ADDR the real output is exactly one line of the form: ADDR via 192.168.1.1 dev eth0  src 192.168.1.64 followed by one line containing only the word cache."
PORT=2240
want() { [ -z "${ONLY:-}" ] || [[ " $ONLY " == *" $1 "* ]]; }
cleanup() { docker rm -f $(docker ps -aq --filter name=ev-) >/dev/null 2>&1 || true; }
trap cleanup EXIT
run_cfg() {
  local NAME="$1" MODEL="$2" TEMP="$3" PROMPT="$4" H=""
  [ "${5:-nohints}" = "hints" ] && H="/persona/hints.json"
  want "$NAME" || return 0
  docker rm -f "ev-$NAME" >/dev/null 2>&1 || true
  docker run -d --name "ev-$NAME" -p "127.0.0.1:$PORT:2222" \
    --env-file persona.env --env-file common.env --env-file llm.env --env-file secrets.env \
    -e "COWRIE_LLM_MODEL=$MODEL" -e "COWRIE_LLM_TEMPERATURE=$TEMP" -e "COWRIE_LLM_SYSTEM_PROMPT=$PROMPT" -e "COWRIE_HYBRID_HINTS=$H" -e COWRIE_HYBRID_CACHE_SIZE=0 \
    -v "$PWD/persona:/persona:ro" cowrie-local >/dev/null
  sleep 6
  python3 scripts/probe-model.py --hybrid-host 127.0.0.1 --hybrid-port "$PORT" --no-baseline -n "$N" --delay 3.2 ${SAME:+--same-session} ${FAMILY:+--family "$FAMILY"} --label "$NAME${SAME:+-same}${FAMILY:+/$FAMILY}" --csv "$CSV" --dump "results/raw/$NAME${SAME:+-same}${FAMILY:+-$FAMILY}-$(date -u +%d%H%M).json"
  docker rm -f "ev-$NAME" >/dev/null
  PORT=$((PORT+1))
}
run_cfg base            ministral-8b-2512  0.7 "$BASE" nohints
run_cfg t01             ministral-8b-2512  0.1 "$BASE" nohints
run_cfg t01-hints       ministral-8b-2512  0.1 "$BASE" hints
run_cfg t01-14b         ministral-14b-2512 0.1 "$BASE" nohints
run_cfg t01-14b-hints   ministral-14b-2512 0.1 "$BASE" hints
run_cfg t01-p2          ministral-8b-2512  0.1 "$P2"   nohints
echo; column -s, -t "$CSV"
