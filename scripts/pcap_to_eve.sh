#!/usr/bin/env bash
# Lapisan 1 (mode replay): PCAP -> eve.json lewat Suricata.
# Pakai: scripts/pcap_to_eve.sh <dir_pcap> <dir_eve> [jumlah_paralel]
set -euo pipefail
P=$1; O=$2; J=${3:-3}; H=$(cd "$(dirname "$0")/.." && pwd)
export O H; mkdir -p "$O"
one(){ n=$(basename "$1" .pcap); [ -s "$O/$n/eve.json" ] && exit 0; mkdir -p "$O/$n"
  suricata -c "$H/config/suricata-lab.yaml" -k none -r "$1" -l "$O/$n" >"$O/$n/run.log" 2>&1 || echo "GAGAL $n"; }
export -f one
ls "$P"/*.pcap | xargs -P "$J" -I{} bash -c 'one {}'
