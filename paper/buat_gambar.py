"""Buat grafik paper dari results/*.csv. Jalankan dari akar repositori: python3 paper/buat_gambar.py"""
import pandas as pd, numpy as np, matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from PIL import Image
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 7, "axes.spines.top": False, "axes.spines.right": False, "axes.edgecolor": "#999999", "axes.labelcolor": "#191919",
                     "xtick.color": "#666666", "ytick.color": "#666666", "axes.linewidth": .6, "pdf.fonttype": 42})
C = ["#257de0", "#f47230", "#00b894"]; INK = "#191919"; O = "paper/gambar/"
# 1. recall terhadap jeda serangan (rata-rata tertimbang jumlah alur)
d = pd.read_csv("results/slowrate.csv"); d["hit"] = d.n * d.recall; g = d.groupby(["sistem", "jeda_s"])[["hit", "n"]].sum(); r = (g.hit / g.n).unstack(0)
f, a = plt.subplots(figsize=(3.4, 2.05)); x = np.arange(len(r))
for (k, l), c, m in zip([("LightGBM (setelah tuning)", "LightGBM setelah tuning"), ("LightGBM (sebelum tuning)", "LightGBM sebelum tuning"), ("Aturan ambang statis", "Aturan statis")], C, "osD"):
    a.plot(x, r[k], color=c, lw=1.6, marker=m, ms=4.5, mec="white", mew=.7, label=l, clip_on=False, zorder=3); a.annotate(f"{r[k].iloc[-1]:.2f}".replace(".", ","), (x[-1], r[k].iloc[-1]), xytext=(6, -2), textcoords="offset points", color=INK)
a.set_xticks(x, [str(i) for i in r.index]); a.set_ylim(0, 1.0); a.set_yticks([0, .25, .5, .75, 1], ["0", "0,25", "0,50", "0,75", "1"]); a.grid(axis="y", color="#e6e6e6", lw=.5); a.set_axisbelow(True); a.tick_params(length=0)
a.set_xlabel("Jeda rata-rata antaralur serangan (detik)"); a.set_ylabel("Recall"); f.legend(loc="upper center", ncol=3, frameon=False, fontsize=5.9, handlelength=1.4, columnspacing=.8, handletextpad=.4, bbox_to_anchor=(.5, 1.02)); f.tight_layout(rect=(0, 0, 1, .94)); f.savefig(O + "slowrate.pdf"); print(r.round(3).to_string())
# 2. MTTD per insiden, dua pengulangan
e = pd.concat([pd.read_csv("results/uji-1/e2e.csv").assign(u=1), pd.read_csv("results/e2e.csv").assign(u=2)]); e = e[e.kelas != "benign"]; e["s"] = e.id.str.split("#").str[0]
o = ["FTP-BruteForce", "SSH-Bruteforce", "DoS-Hulk", "DoS-SlowHTTPTest", "PortScan-1Mar", "Web-23Feb"]; N = ["FTP brute force", "SSH brute force", "DoS Hulk", "SlowHTTPTest", "Port scan", "Serangan web"]
f, a = plt.subplots(figsize=(3.4, 1.95))
for u, c, m, dy in ((1, C[0], "o", .13), (2, C[1], "s", -.13)):
    q = e[e.u == u]; a.scatter(q.MTTD_s, [len(o) - 1 - o.index(s) + dy for s in q.s], s=20, c=c, marker=m, ec="white", lw=.6, label=f"Pengulangan {u}", zorder=3)
a.set_xscale("log"); a.set_xticks([.3, 1, 3, 10, 30, 60], ["0,3", "1", "3", "10", "30", "60"]); a.minorticks_off(); a.set_xlim(.2, 90); a.set_yticks(range(len(o)), N[::-1]); a.tick_params(length=0); a.grid(axis="x", color="#e6e6e6", lw=.5); a.set_axisbelow(True)
a.set_xlabel("Waktu sampai insiden pertama (detik, skala log)"); f.legend(loc="upper center", ncol=2, frameon=False, fontsize=6.3, bbox_to_anchor=(.6, 1.02)); f.tight_layout(rect=(0, 0, 1, .94)); f.savefig(O + "mttd.pdf")
m = e.groupby("u")[["MTTD_s"]].agg(["mean", "median"]); print(m); print(e.groupby(["s", "u"]).MTTD_s.mean().unstack().round(2)); print(e[e.tindakan == "BLOKIR"].groupby("u").MTTR_s.agg(["mean", "median", "max"]))
# 3. potongan tangkapan layar
i = Image.open("results/kibana_dasbor.png").convert("RGB"); print(i.size); i.crop((0, 310, 3000, 1830)).resize((2000, 1013), Image.LANCZOS).save(O + "kibana.png", optimize=True)
i = Image.open("results/konsol_analis.png").convert("RGB"); print(i.size); i.crop((0, 0, 2400, 1010)).save(O + "konsol.png", optimize=True)
