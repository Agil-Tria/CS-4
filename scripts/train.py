"""Latih, bandingkan, ekspor ONNX, dan tetapkan ambang batas. Pakai: train.py <dir_fitur>"""
import sys, os, json, time, hashlib, glob
H = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, H)
import numpy as np, pandas as pd, lightgbm as lgb, onnxruntime as ort
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.metrics import f1_score, precision_recall_fscore_support, confusion_matrix
from sigap.features import FEATURES
from sigap import rules_baseline
from sigap.slowrate import thin
CL = ["benign", "bruteforce", "dos", "portscan", "webattack"]; SEED = 42
TEST_DAYS = {"2018-02-16", "2018-02-23", "2018-03-01"}

def load(d):
    df = pd.concat([pd.read_parquet(f) for f in sorted(glob.glob(d + "/*.parquet"))], ignore_index=True)
    q = df.groupby(["day", "scenario"]).ts_end.rank(pct=True)
    sp = np.where(q <= .8, "train", "val").astype(object)
    b = (df.label == "bruteforce").values          # brute force hanya ada pada 14 Feb: dipisah menurut waktu
    sp[b] = np.where(q[b] <= .6, "train", np.where(q[b] <= .7, "val", "test"))
    sp[df.day.isin(TEST_DAYS).values] = "test"
    df["split"] = sp
    return df

def metrics(y, p):
    a, b = y != "benign", p != "benign"; tp, fp, fn, tn = (a & b).sum(), (~a & b).sum(), (a & ~b).sum(), (~a & ~b).sum()
    pr, rc = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
    return dict(precision=pr, recall=rc, f1=2 * pr * rc / max(pr + rc, 1e-9), fpr=fp / max(fp + tn, 1),
                macro_f1=f1_score(y, p, labels=CL, average="macro", zero_division=0), tp=int(tp), fp=int(fp), fn=int(fn), tn=int(tn))

def decide(P, t):
    """Ambang: anggap serangan bila 1-P(benign) >= t, kelas = kelas serangan terbesar."""
    return np.where(1 - P[:, 0] >= t, np.array(CL)[1 + P[:, 1:].argmax(1)], "benign")

if __name__ == "__main__":
    df = load(sys.argv[1]); M = f"{H}/models"; R = f"{H}/results"
    m = df[df.label.isin(CL)]
    tr = m[m.split == "train"]
    tr = pd.concat([g.sample(min(len(g), 40000), random_state=SEED) for _, g in tr.groupby(["scenario", "day"])])
    va, te = m[m.split == "val"], m[m.split == "test"]
    # batasi serangan volumetrik agar satu skenario tidak mendominasi metrik
    cap = lambda d, n: pd.concat([g.sample(min(len(g), n), random_state=SEED) for _, g in d.groupby(["scenario", "day"])]).sort_values("ts_end")
    atk = lambda sp: m[(m.split == sp) & (m.label != "benign")]
    aug = pd.concat([thin(atk("train"), g, seed=g) for g in (3, 10, 20, 45)])           # tuning: hanya dari hari latih
    vs = pd.concat([thin(atk("val"), g, seed=100 + g) for g in (8, 25)])
    va, te = cap(va, 20000), cap(te, 50000)
    slow = {g: thin(atk("test"), g, seed=200 + g) for g in (1, 5, 15, 30, 60)}
    print({k: d.groupby("scenario").size().to_dict() for k, d in (("train", tr), ("aug", aug), ("val", va), ("test", te), ("slow15", slow[15]))}, flush=True)
    print("SSH/FTP benign di data latih:", int((tr[tr.label == "benign"].app_ssh == 1).sum()), int((tr[tr.label == "benign"].dest_port == 21).sum()))
    def weights(y): return np.sqrt(len(y) / np.bincount(y))[y]
    sl = FunctionTransformer(lambda X: np.sign(X) * np.log1p(np.abs(X)))
    mk = {
        "Regresi Logistik": lambda: make_pipeline(sl, StandardScaler(), LogisticRegression(max_iter=400)),
        "Random Forest": lambda: RandomForestClassifier(150, min_samples_leaf=3, n_jobs=4, random_state=SEED),
        "LightGBM": lambda: lgb.LGBMClassifier(n_estimators=120, num_leaves=31, learning_rate=.08, min_child_samples=30, subsample=.8,
                                       subsample_freq=1, colsample_bytree=.7, reg_lambda=2, random_state=SEED, n_jobs=4, verbose=-1)}
    ye = te.label.values; bn = te[te.label == "benign"]; bg = df[(df.label == "background") & (df.split == "test")]
    rows, ev, keep = [], [], {}
    def evaluate(tag, tau, f, fit_s):
        pb = f(bg); r = dict(sistem=tag, tau=tau, latih_s=fit_s, **metrics(ye, f(te)), alert_background=float((pb != "benign").mean()))
        mix = pd.concat([slow[15], slow[30], slow[60], bn]); x = metrics(mix.label.values, f(mix))
        rows.append({**r, "slow_precision": x["precision"], "slow_recall": x["recall"], "slow_f1": x["f1"], "slow_macro_f1": x["macro_f1"]})
        for g, d in slow.items():
            p = f(d)
            for s_, q in d.assign(p=p).groupby("scenario"): ev.append(dict(sistem=tag, jeda_s=g, skenario=s_, n=len(q), recall=float((q.p != "benign").mean())))
    for tag, extra, vv in (("sebelum tuning", None, va), ("setelah tuning", aug, pd.concat([va, vs]))):
        T = tr if extra is None else pd.concat([tr, extra]); y = T.label.map(CL.index).values; w = weights(y)
        for n, f in mk.items():
            c, t0 = f(), time.time()
            c.fit(T[FEATURES].values, y, **({"logisticregression__sample_weight": w} if n.startswith("Reg") else {"sample_weight": w})); dt = round(time.time() - t0, 1)
            if extra is None: t = .5
            else:                                                    # ambang terkecil dengan FPR validasi <= 0,1 %, dijepit [0.30, 0.95]
                neg = np.sort(1 - c.predict_proba(va[va.label == "benign"][FEATURES].values)[:, 0])
                t = round(float(np.clip(neg[int(np.ceil(.999 * len(neg))) - 1] + 1e-6, .30, .95)), 4)
            evaluate(f"{n} ({tag})", t, lambda d, c=c, t=t: decide(c.predict_proba(d[FEATURES].values), t), dt); keep[n, tag] = (c, t)
    evaluate("Aturan ambang statis", None, rules_baseline.predict, 0)
    res = pd.DataFrame(rows); res.to_csv(R + "/model_comparison.csv", index=False)
    print(res.drop(columns=["tp", "fn", "tn", "latih_s"]).round(4).to_string())
    E_ = pd.DataFrame(ev); E_.to_csv(R + "/slowrate.csv", index=False)
    print(E_[E_.sistem.str.contains("LightGBM|statis")].pivot_table(index=["sistem", "skenario"], columns="jeda_s", values="recall").round(3).to_string())
    c, t = keep["LightGBM", "setelah tuning"]; p = decide(c.predict_proba(te[FEATURES].values), t)
    per = [dict(skenario=s, kelas=g.label.iloc[0], n=len(g), terdeteksi=float((p[g.pos] != "benign").mean()), kelas_tepat=float((p[g.pos] == g.label).mean()))
           for s, g in te.assign(pos=np.arange(len(te))).groupby("scenario")]
    pd.DataFrame(per).to_csv(R + "/per_scenario.csv", index=False); print(pd.DataFrame(per).round(4).to_string())
    pd.DataFrame(confusion_matrix(ye, p, labels=CL), index=CL, columns=CL).to_csv(R + "/confusion.csv")
    pb = decide(c.predict_proba(bg[FEATURES].values), t); bgr = {str(k): int(v) for k, v in zip(*np.unique(pb, return_counts=True))}; print("background", bgr)
    # ekspor
    from onnxmltools import convert_lightgbm
    from onnxmltools.convert.common.data_types import FloatTensorType
    ox = convert_lightgbm(c.booster_, initial_types=[("x", FloatTensorType([None, len(FEATURES)]))], zipmap=False, target_opset=15)
    open(M + "/model.onnx", "wb").write(ox.SerializeToString()); c.booster_.save_model(M + "/model.txt")
    s = ort.InferenceSession(M + "/model.onnx", providers=["CPUExecutionProvider"])
    X = te[FEATURES].values.astype("float32")[:20000]; d = np.abs(s.run(None, {"x": X})[1] - c.predict_proba(X)).max()
    print("selisih maks ONNX vs LightGBM:", d); assert d < 1e-3
    imp = pd.Series(np.abs(np.stack(np.split(c.booster_.predict(te[FEATURES].sample(4000, random_state=1).values, pred_contrib=True), 5, 1))[..., :-1]).mean((0, 1)), FEATURES).sort_values(ascending=False)
    imp.to_csv(R + "/shap_global.csv", header=["mean_abs_shap"]); print(imp.head(10).round(3).to_dict())
    json.dump(dict(version="1.0.0", classes=CL, features=FEATURES, tau_alert=round(t, 4), seed=SEED, background_test=bgr,
                   sha256=hashlib.sha256(open(M + "/model.onnx", "rb").read()).hexdigest()), open(M + "/meta.json", "w"), indent=1)
