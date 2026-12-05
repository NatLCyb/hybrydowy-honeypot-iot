#!/usr/bin/env bash
# Uruchamia pośrednika do API modelu. Klucz jest w ~/secrets/proxy.env, poza repozytorium.
set -euo pipefail
cd "$(dirname "$0")/.."
docker network inspect llmnet >/dev/null 2>&1 || docker network create llmnet >/dev/null
docker rm -f llm-proxy 2>/dev/null || true
docker run -d --name llm-proxy --restart unless-stopped --network name=llmnet,gw-priority=1 \
  --env-file "$HOME/secrets/proxy.env" \
  -v "$PWD/proxy/default.conf.template:/etc/nginx/templates/default.conf.template:ro" \
  --cap-drop ALL --security-opt no-new-privileges --memory 128m --pids-limit 64 \
  --log-opt max-size=10m --log-opt max-file=3 \
  nginxinc/nginx-unprivileged:alpine
docker network connect --ip 172.30.0.10 honeynet llm-proxy
