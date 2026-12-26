# Video demonstrasi

Naskah per adegan ada di `naskah.json`, slide di `slides.html`, perintah demo di `demo.sh`.

## Memakai suara sendiri (disarankan)
- **Isi suara:** bisukan video, baca takarir di layar sambil merekam suara, lalu gabungkan di editor video.
- **Rekam layar sendiri:** jalankan `bash scripts/run_e2e.sh` sekali untuk memastikan sistem berfungsi, lalu saat merekam:
  1. `docker compose down -v`, kosongkan `data/live/eve.json`, `docker compose up -d`, tunggu ± 1 menit, `python3 scripts/kibana_dashboard.py`
  2. `video/demo.sh status`, lalu `video/demo.sh kebijakan`
  3. `python3 scripts/replay_live.py & video/demo.sh aksi` sambil membuka dasbor Kibana (170 detik)
  4. `video/demo.sh alert`, konsol analis, `video/demo.sh firewall`, `video/demo.sh privasi`, `video/demo.sh audit`
  5. Setelah replay selesai ditambah 15 detik: `video/demo.sh evaluasi` (menimpa `results/e2e*`)

## Membuat ulang otomatis (Linux)
Perlu Xvfb, xterm, xdotool, ffmpeg, Playwright, `pip install piper-tts soundfile`, dan model suara Piper `id_ID-news_tts-medium`.
```bash
python3 video/buat_suara.py <dir_model> /tmp/suara
Xvfb :77 -screen 0 1920x1000x24 &
DISPLAY=:77 node video/rekam.js /tmp/suara /tmp/rekaman      # sistem harus baru dan kosong
python3 video/gabung.py /tmp/rekaman /tmp/suara demo.mp4
```
