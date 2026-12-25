# Menyambungkan lab Suricata milik kelompok (Lapisan 1)
1. Di lab terisolasi, jalankan Suricata pada antarmuka yang melihat trafik ke server target:
   `suricata -c config/suricata-lab.yaml -i <antarmuka> -l data/live`
2. Pipeline mengikuti `data/live/eve.json` secara otomatis, sama seperti saat replay.
3. Untuk memblokir sungguhan, jalankan `sigap/enforcer.py` pada gateway/firewall lab dan arahkan `ENFORCER_URL` ke sana. Ujilah dahulu dengan `ENFORCER_MODE=dry-run`.
4. Sesuaikan `config/policy.yaml`: `whitelist` (komputer Anda sendiri!) dan `asset_criticality`.
5. Catat waktu mulai tiap skenario; MTTD = waktu insiden pertama − waktu mulai, MTTR = waktu `BLOCK` − waktu insiden.

Hanya jalankan pengujian pada sistem milik sendiri atau yang sudah memberi izin.
