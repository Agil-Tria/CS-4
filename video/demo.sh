#!/usr/bin/env bash
# Perintah demo singkat. Pakai: video/demo.sh {status|kebijakan|aksi|alert|firewall|privasi|audit|evaluasi}
cd "$(dirname "$0")/.."; . ./.env; ES=http://127.0.0.1:9200; B=$'\e[1;36m'; N=$'\e[0m'
fw(){ docker compose exec -T gateway ipset list sigap_block | sed -n '/Members/,$p' | tail -n +2; }
case $1 in
 status) echo "${B}Kontainer${N}"; docker compose ps --format '{{.Service}}|{{.Status}}' | awk -F'|' '{printf "  %-16s%s\n",$1,$2}'; echo "${B}Mesin AI${N}"; curl -s 127.0.0.1:8000/health | python3 -c "import json,sys;d=json.load(sys.stdin);print('  versi model',d['model_version'],'| ambang alert',d['tau_alert'],'| status',d['status'])"; echo "${B}IP yang diblokir firewall:${N} $(fw | wc -l)";;
 kebijakan) grep -v '^ *#' config/policy.yaml;;
 firewall) echo "${B}Isi ipset sigap_block (sisa waktu dalam detik)${N}"; fw; echo "Jumlah: $(fw | wc -l)";;
 privasi) echo "${B}Cari IP asli penyerang 203.0.113.20 di semua indeks SIEM${N}"; curl -s "$ES/sigap-*/_count?q=%22203.0.113.20%22" | python3 -c "import json,sys;print('  dokumen ditemukan:',json.load(sys.stdin)['count'])"; echo "${B}Sumber yang tersimpan di SIEM${N}"; curl -s "$ES/sigap-incidents/_search?size=3&_source=src_pseudo,label,risk" | python3 -c "import json,sys;[print('  ',h['_source']) for h in json.load(sys.stdin)['hits']['hits']]";;
 audit) curl -s -H "X-API-Key: $SOAR_KEY" 127.0.0.1:8001/audit/verify; echo;;
 aksi|alert|evaluasi) ${PY:-python3} video/demo.py "$1";;
esac
