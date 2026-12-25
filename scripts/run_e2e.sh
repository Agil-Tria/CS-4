#!/usr/bin/env bash
# Uji ujung-ke-ujung dari keadaan bersih: +-4 menit. PERINGATAN: menghapus volume SIGAP (indeks & audit uji sebelumnya).
set -euo pipefail; cd "$(dirname "$0")/.."; PY=${PY:-python3}
docker compose down -v; mkdir -p data/live; : > data/live/eve.json
docker compose up -d ${UP_ARGS:-}
for i in $(seq 120); do [ "$(docker compose logs pipeline correlator 2>/dev/null | grep -c siap)" = 2 ] && break; sleep 1; done
sleep 20; $PY scripts/replay_live.py; sleep 15; $PY scripts/evaluate_e2e.py
