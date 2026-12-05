#!/usr/bin/env bash
# Kopiuje logi obu wariantów i log pośrednika z maszyny do ~/dane-honeypot.
set -euo pipefail
mkdir -p ~/dane-honeypot
D=$(date +%F-%H%M)
for V in baseline hybrid; do
  ssh honeypot "docker run --rm -v cowrie-$V-var:/v busybox tar czf - -C /v log/cowrie" > ~/dane-honeypot/$V-$D.tgz
done
ssh honeypot "docker logs llm-proxy 2>&1" > ~/dane-honeypot/llm-proxy-$D.log
ls -lh ~/dane-honeypot | tail -5
