"""Satukan rekaman layar, narasi, dan subtitle. Pakai: gabung.py <dir_rekaman> <dir_suara> <keluaran.mp4>"""
import json, subprocess, sys, textwrap
import numpy as np, soundfile as sf
O, SU, F = sys.argv[1:4]; L = json.load(open(O + "/waktu.json")); sr = sf.info(f"{SU}/{L[0]['id']}_0.wav").samplerate
total = float(subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", O + "/layar.mkv"])); a = np.zeros(int(total * sr) + sr, "float32")
for l in L:
    x, _ = sf.read(f"{SU}/{l['id']}_{l['i']}.wav", dtype="float32"); i = int(l["mulai"] * sr); a[i:i + len(x)] += x[:len(a) - i]
sf.write(O + "/narasi.wav", a[:int(total * sr)], sr)
def t(s, k=","): m = int(round(s * 1000)); return f"{m // 3600000:02d}:{m // 60000 % 60:02d}:{m // 1000 % 60:02d}{k}{m % 1000:03d}"
C = []                                    # pecah kalimat menjadi takarir maksimal dua baris seimbang, waktu sebanding panjang teks
for l in L:
    z = l["teks"]; k = -(-len(z) // 190); w = textwrap.wrap(z, len(z) / k + 12); g = ["\n".join(textwrap.wrap(q, max(60, len(q) / 2 + 8))) if len(q) > 95 else q for q in w]; n = sum(map(len, g)); s = l["mulai"]
    for q in g: d = l["durasi"] * len(q) / n; C.append((s, s + d + (.4 if q is g[-1] else 0), q)); s += d
open(F.replace(".mp4", ".srt"), "w").write("\n".join(f"{i}\n{t(a_)} --> {t(b_)}\n{q}\n" for i, (a_, b_, q) in enumerate(C, 1)))
A = "[Script Info]\nPlayResX: 1920\nPlayResY: 1080\nWrapStyle: 2\n\n[V4+ Styles]\nFormat: Name, Fontname, Fontsize, PrimaryColour, OutlineColour, BackColour, Bold, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV\nStyle: D,Inter,29,&H00FFFFFF,&H00000000,&H00000000,0,1,0,0,5,40,40,0\n\n[Events]\nFormat: Layer, Start, End, Style, Text\n"
open(O + "/teks.ass", "w").write(A + "".join(f"Dialogue: 0,{t(a_, '.')[1:-1]},{t(b_, '.')[1:-1]},D,{{\\pos(960,1040)}}" + q.replace("\n", "\\N") + "\n" for a_, b_, q in C))
subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", O + "/layar.mkv", "-i", O + "/narasi.wav", "-vf", f"pad=1920:1080:0:0:color=0x0b1116,ass={O}/teks.ass", "-af", "loudnorm=I=-16:TP=-1.5,aresample=48000", "-c:v", "libx264", "-preset", "veryfast", "-crf", "21", "-pix_fmt", "yuv420p",
                "-c:a", "aac", "-b:a", "128k", "-movflags", "+faststart", "-metadata", "title=SIGAP-IDS - Demo Tugas 4 Cyber Security", F], check=True); print("durasi", round(total, 1), "detik")
