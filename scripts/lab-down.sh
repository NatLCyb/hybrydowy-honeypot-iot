#!/usr/bin/env bash
# Usuwa kontenery i sieci laboratorium. Logi trzeba wcześniej skopiować przez docker cp.
for c in lab-agent lab-fa lab-fb lab-fn lab-fs lab-fo lab-hybrid lab-baseline lab-proxy; do docker rm -f "$c" >/dev/null 2>&1 || true; done
for n in hp-lab-int hp-lab-ext; do docker network rm "$n" >/dev/null 2>&1 || true; done
echo "srodowisko laboratoryjne usuniete"
