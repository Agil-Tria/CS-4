"""Ablasi: apakah model hanya menghafal 'SSH = serangan'? Pakai: ablation_ssh.py <dir_fitur>"""
import sys, os; H = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path[:0] = [H, H + "/scripts"]
import numpy as np, pandas as pd, lightgbm as lgb
from train import load, metrics, CL, SEED, FEATURES, thin
df = load(sys.argv[1]); m = df[df.label.isin(CL)]; cap = lambda d, n: pd.concat([g.sample(min(len(g), n), random_state=SEED) for _, g in d.groupby(["scenario", "day"])])
atk = lambda s: m[(m.split == s) & (m.label != "benign")]
T = pd.concat([cap(m[m.split == "train"], 40000)] + [thin(atk("train"), g, seed=g) for g in (3, 10, 20, 45)]); y = T.label.map(CL.index).values; w = np.sqrt(len(y) / np.bincount(y))[y]
te = cap(m[m.split == "test"], 50000); slow = pd.concat([thin(atk("test"), g, seed=200 + g) for g in (15, 30, 60)]); bg = df[(df.label == "background") & (df.split == "test")]; ssh = bg[bg.app_ssh == 1]
R = []
for n, F in (("44 fitur", FEATURES), ("tanpa app_ssh", [f for f in FEATURES if f != "app_ssh"]), ("tanpa semua app_*", [f for f in FEATURES if not f.startswith("app_")])):
    c = lgb.LGBMClassifier(n_estimators=120, num_leaves=31, learning_rate=.08, min_child_samples=30, subsample=.8, subsample_freq=1, colsample_bytree=.7, reg_lambda=2, random_state=SEED, n_jobs=4, verbose=-1).fit(T[F].values, y, sample_weight=w)
    a = lambda d: 1 - c.predict_proba(d[F].values)[:, 0] >= .3
    r = metrics(te.label.values, np.where(a(te), "x", "benign")); R.append(dict(fitur=n, recall=r["recall"], fpr=r["fpr"], slow_recall=a(slow).mean(), slow_recall_ssh=a(slow[slow.scenario == "SSH-Bruteforce"]).mean(), alert_background=a(bg).mean(), alert_background_ssh=a(ssh).mean(), n_bg_ssh=len(ssh)))
R = pd.DataFrame(R); R.to_csv(H + "/results/ablation_ssh.csv", index=False); print(R.round(4).to_string())
