# Tata kelola, privasi, dan keterbatasan

## Kaitan dengan UU PDP No. 27/2022
Alamat IP dapat menjadi data pribadi bila dikombinasikan untuk mengidentifikasi seseorang, sehingga diperlakukan sebagai data pribadi.
Periksa kembali nomor pasal pada naskah resmi UU sebelum mengutipnya di paper.

| Prinsip | Penerapan |
|---|---|
| Pembatasan data | Hanya metadata alur; payload, user-agent, dan URL tidak disimpan di SIEM |
| Pseudonimisasi | IP sumber → HMAC-SHA256 berkunci |
| Pembatasan akses | Pemulihan IP hanya di SOAR (kunci `ENC_KEY`), untuk keperluan pemblokiran |
| Akuntabilitas | Setiap keputusan tercatat dengan pelaku dan alasan, dirantai dengan hash (`/audit/verify`) |
| Retensi | Belum otomatis; atur ILM Elasticsearch sesuai kebijakan organisasi |

Pseudonimisasi bukan anonimisasi: selama kunci ada, data masih dapat dikaitkan kembali. `dest_ip` (server internal) tidak disamarkan. Basis data SOAR menyimpan IP yang sedang diblokir.

## Keterbatasan (jujur)
1. **Dataset uji mudah dipisahkan.** Aturan statis pun mencapai F1 ±0,999 pada serangan bervolume penuh, jadi F1 tinggi model di sana bukan bukti keunggulan. Bedanya baru tampak pada uji slow-rate.
2. **Tidak ada SSH/FTP/RDP normal di data latih.** FPR untuk login admin yang sah belum terukur.
3. **Label dataset bermasalah.** Alur "DoS-SlowHTTPTest" berisi koneksi gagal ke port 21, tidak terbedakan dari FTP-BruteForce.
4. **Alur internet tak berlabel** sering memicu alert setelah tuning (lihat `alert_background`), dan sebagian kelasnya keliru. Kebenarannya tidak diketahui.
5. **Brute force dibagi menurut waktu**, bukan hari, karena hanya ada satu hari rekaman.
6. **Uji slow-rate adalah simulasi pada data** (alur dijarangkan), bukan serangan lambat sungguhan.
7. **MTTD/MTTR dari replay 1x**; blokir benar terpasang di ipset, tetapi trafik replay tidak melewati firewall itu.
8. **Alur panjang** (mis. sesi web 1 menit) baru dinilai setelah selesai.
9. Elasticsearch dijalankan tanpa autentikasi dan hanya terbuka di 127.0.0.1. Jangan dipakai di produksi.
10. **Alarm palsu tingkat insiden.** Pada uji ujung-ke-ujung, 4 dari 5 host normal memunculkan satu insiden risiko rendah (33–41, kelas "webattack"). Semuanya hanya dicatat; tidak ada yang dieskalasi atau diblokir.
11. **MTTR hanya waktu mesin.** Untuk insiden yang dieskalasi, angka itu adalah waktu sampai masuk antrean analis, bukan waktu keputusan manusia. Keputusan `analis-demo` pada tangkapan layar dijalankan oleh skrip.
