# SIGAP-IDS – deteksi & respons intrusi berbasis AI (ujung ke ujung)

Purwarupa Tugas 4 PJ065 Cyber Security. **Lapisan 2–5 lengkap**; Lapisan 1 memakai replay PCAP asli CSE-CIC-IDS2018 yang diolah Suricata, atau Suricata di lab Anda sendiri.

```
 L1 Suricata / replay ──eve.json──▶ L2 pipeline ──fitur──▶ L3 AI Engine (ONNX + TreeSHAP)
                                        │ alert (IP disamarkan)
                                        ▼
        L5 SOAR ◀──insiden── korelator ◀── L4 Elasticsearch + Kibana (MITRE ATT&CK)
          ├─ LOG       risiko < 60
          ├─ ESCALATE  60–<85, whitelist, atau bukti kurang → analis (HITL)
          └─ BLOCK     ≥ 85 dan ≥ 5 alert → ipset/iptables, rollback otomatis 15 menit
```

## Menjalankan (Docker + Python 3.10+, RAM bebas ± 4 GB)
```bash
python3 scripts/make_env.py                 # kunci acak ke .env
docker compose build
pip install -r requirements-dev.txt
bash scripts/run_e2e.sh                     # ± 4 menit, MENGHAPUS data uji SIGAP sebelumnya
python3 scripts/kibana_dashboard.py         # lalu buka http://127.0.0.1:5601/app/dashboards#/view/sigap
```
Linux: bila Elasticsearch gagal mulai, jalankan `sudo sysctl -w vm.max_map_count=262144`.
Konsol analis: <http://127.0.0.1:8001/console> (kunci API = `SOAR_KEY` di `.env`). Uji unit: `python3 -m pytest tests`.
`data/replay/` sudah menyertakan lini masa uji, jadi dataset besar tidak perlu diunduh untuk demo.

## Isi repositori
| Lokasi | Isi |
|---|---|
| `sigap/features.py`, `pipeline.py` | L2: fitur streaming, peredam alert |
| `sigap/engine.py`, `models/` | L3: inferensi + XAI |
| `sigap/siem.py`, `correlator.py` | L4: indeks, aturan korelasi |
| `sigap/policy.py`, `soar.py`, `enforcer.py`, `config/policy.yaml` | L5: kebijakan, HITL, firewall |
| `scripts/train.py`, `build_features.py`, `prepare_slices.py` | Pelatihan dan penyusunan data uji |
| `results/` | Semua angka dan tangkapan layar |
| `docs/` | Skema JSON, tata kelola & **keterbatasan**, integrasi lab |

## Melatih ulang dari awal
1. Ambil PCAP dari bucket resmi `s3://cse-cic-ids2018` (berkas per host ada di dalam `pcap.zip` tiap hari; bisa dibaca sebagian lewat HTTP range). Daftar host: 14-02 (69.25, .10, .12, .17), 15-02 (69.25, .11, .14, .23), 16-02 (69.25-part1, .8, .13, .19, .29), 22-02 (69.28, .5, .16, .20), 23-02 (69.28, .4, .6, .30, .26), 28-02 (69.24 p1–p2), 01-03 (69.13 p1–p3). Namai `<tgl>_<host>.pcap`, contoh `14-02_69.25.pcap`, `28-02_69.24-p2.pcap`.
2. `scripts/pcap_to_eve.sh pcap eve` → `python3 scripts/build_features.py eve feat` → `python3 scripts/train.py feat` → `python3 scripts/prepare_slices.py eve feat`

Pembagian data: latih = 14, 15, 22, 28 Feb; uji = 16, 23 Feb dan 1 Mar (hari berbeda, termasuk DoS-Hulk yang tidak pernah dilatih). Brute force hanya ada 14 Feb sehingga dibagi menurut waktu (60/10/30).

Dataset: Canadian Institute for Cybersecurity & CSE, *CSE-CIC-IDS2018*, <https://www.unb.ca/cic/datasets/ids-2018.html>.
