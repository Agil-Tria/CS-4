"""Lapisan 3 - mesin inferensi (ONNX Runtime) + XAI (TreeSHAP) di balik REST API."""
import hashlib, json, os, threading, time
from collections import deque
import numpy as np, onnxruntime as ort, lightgbm as lgb

class Engine:
    def __init__(self, d):
        self.meta = json.load(open(f"{d}/meta.json")); raw = open(f"{d}/model.onnx", "rb").read()
        if hashlib.sha256(raw).hexdigest() != self.meta["sha256"]:
            raise RuntimeError("Integritas model gagal: sha256 tidak cocok")
        o = ort.SessionOptions(); o.intra_op_num_threads = 1; o.inter_op_num_threads = 1
        self.s = ort.InferenceSession(raw, o, providers=["CPUExecutionProvider"])
        self.b = lgb.Booster(model_file=f"{d}/model.txt")
        self.F, self.C, self.tau = self.meta["features"], self.meta["classes"], float(os.environ.get("TAU_ALERT", self.meta["tau_alert"]))
        self.lk = threading.Lock()

    def predict(self, rows, explain=True, top=5):
        X = np.array([[r[f] for f in self.F] for r in rows], dtype=np.float32)
        if not np.isfinite(X).all(): raise ValueError("fitur tidak valid (NaN/inf)")
        P = self.s.run(None, {"x": X})[1]
        score = 1 - P[:, 0]; k = 1 + P[:, 1:].argmax(1); hit = score >= self.tau
        out = [{"threat_score": round(float(score[i]), 5), "is_alert": bool(hit[i]),
                "label": self.C[k[i]] if hit[i] else "benign", "confidence": round(float(P[i, k[i]]), 5)} for i in range(len(rows))]
        idx = np.flatnonzero(hit)
        if explain and len(idx):      # XAI hanya untuk alert: menjaga latensi jalur normal
            with self.lk:
                S = np.stack(np.split(self.b.predict(X[idx], pred_contrib=True, num_threads=1), len(self.C), axis=1))
            for n, i in enumerate(idx):
                s = S[k[i], n, :-1]
                out[i]["explanation"] = [{"feature": self.F[j], "value": round(float(X[i, j]), 4), "shap": round(float(s[j]), 4)}
                                         for j in np.argsort(-np.abs(s))[:top]]
        return out

def create_app():
    from fastapi import FastAPI, HTTPException
    from pydantic import BaseModel, Field
    E, lat, app = Engine(os.environ.get("MODEL_DIR", "models")), deque(maxlen=20000), FastAPI(title="SIGAP AI Engine")
    class Req(BaseModel):
        flows: list[dict[str, float]] = Field(min_length=1, max_length=1024)
        explain: bool = True
    @app.post("/predict")
    def predict(r: Req):
        t = time.perf_counter()
        try: o = E.predict(r.flows, r.explain)
        except (KeyError, ValueError) as e: raise HTTPException(422, f"input tidak valid: {e}")
        lat.append((time.perf_counter() - t) * 1000)
        return {"model_version": E.meta["version"], "results": o}
    @app.get("/health")
    def health(): return {"status": "ok", "model_version": E.meta["version"], "tau_alert": E.tau, "sha256": E.meta["sha256"]}
    @app.get("/metrics")
    def metrics():
        a = np.array(lat or [0]); return {"batches": len(lat), "p50_ms": float(np.percentile(a, 50)), "p95_ms": float(np.percentile(a, 95))}
    return app
