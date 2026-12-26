"""Narasi sintetis (Piper id_ID). Pakai: buat_suara.py <dir_model_suara> <dir_keluaran>"""
import json, os, re, sys
import numpy as np, soundfile as sf
from piper import PiperVoice, SynthesisConfig
M, O = sys.argv[1:3]; os.makedirs(O, exist_ok=True); H = os.path.dirname(os.path.abspath(__file__))
UCAP = [("SIGAP-IDS", "Sigap I D S"), ("CSE-CIC-IDS2018", "C S E, C I C, I D S dua ribu delapan belas"), ("AI", "A I"), ("Cyber Security", "saiber sekyuriti"), ("Suricata", "surikata"), ("LightGBM", "lait G B M"), ("SHAP", "syep"),
        ("Elasticsearch", "elastik serc"), ("MITRE ATT&CK", "maiter atek"), ("MITRE T1110", "maiter T seribu seratus sepuluh"), ("Docker", "doker"), ("SOAR", "sor"), ("SIEM", "siem"), ("Brute force", "brut fors"), ("brute force", "brut fors"), ("SSH", "S S H"), ("FTP", "F T P"),
        ("DoS Hulk", "dos halk"), ("Port scan", "port sken"), ("port scan", "port sken"), ("alert", "alert"), ("byte", "bait"), ("rollback", "rolbek"), ("firewall", "faierwol"), ("ipset", "I P set"), ("IP", "I P"), ("F1", "F satu"), ("tuning", "tyuning"), ("baseline", "beislain"), ("red teaming", "red timing"), ("ONNX Runtime", "oniks rantaim"), ("Tuning", "tyuning"), ("GitHub", "git hab"), ("web", "web"), ("dataset", "dataset")]
tts = PiperVoice.load(f"{M}/id_ID-news_tts-medium.onnx"); CFG = SynthesisConfig(length_scale=1.04)
D, tot = {}, 0
for a in json.load(open(H + "/naskah.json")):
    D[a["id"]] = []
    for i, t in enumerate(a["teks"]):
        u = t
        for k, v in UCAP: u = re.sub(rf"(?<![A-Za-z]){re.escape(k)}(?![A-Za-z])", v, u)
        x = np.concatenate([c.audio_float_array for c in tts.synthesize(u, CFG)]); sr = tts.config.sample_rate; x = x / max(1e-6, np.abs(x).max()) * .85; p = f"{O}/{a['id']}_{i}.wav"; sf.write(p, x, sr)
        d = len(x) / sr; D[a["id"]].append(round(d, 3)); tot += d
json.dump(D, open(O + "/durasi.json", "w"), indent=1); print({k: round(sum(v), 1) for k, v in D.items()}, "total", round(tot, 1), "detik")
