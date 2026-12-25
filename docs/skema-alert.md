# Skema JSON

## 1. Masukan: satu baris `eve.json` Suricata (`event_type: flow`)
Kolom yang dipakai: `timestamp, flow_id, src_ip, dest_ip, dest_port, proto, app_proto, flow.{start,end,pkts_*,bytes_*}, tcp.{syn,ack,rst,fin,psh}`.
Untuk `event_type: http`: `http.{url,status,http_method}`. URL hanya diolah di memori menjadi angka; tidak pernah disimpan ke SIEM.

## 2. Alert (`sigap-alerts`)
| Kolom | Arti |
|---|---|
| `src_pseudo` | HMAC-SHA256 IP sumber (dipotong 64 bit); dipakai untuk korelasi |
| `src_token` | IP terenkripsi (Fernet); hanya SOAR yang memegang kunci |
| `threat_score` | 1 − P(benign), 0–1 |
| `label`, `mitre.*` | Kelas dan teknik MITRE ATT&CK |
| `explanation[]` | 5 fitur dengan \|SHAP\| terbesar: `feature, value, shap` |
| `count`, `aggregated` | Jumlah alur yang diwakili; `aggregated: true` = gabungan peredam alert |

## 3. Insiden (`sigap-incidents`)
Hasil korelasi per (sumber, kelas) dalam 120 detik: `incident_id, alerts, max_score, risk, tier, top_features, mitre`.

## 4. Tindakan SOAR (`sigap-soar`)
`action`: LOG, ESCALATE, BLOCK, REJECT, ROLLBACK. `actor`: `playbook` atau `analis:<nama>`.
