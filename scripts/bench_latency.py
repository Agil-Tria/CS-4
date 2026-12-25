"""Ukur latensi: LightGBM vs ONNX Runtime, dengan/tanpa XAI. Jalankan saat sistem lain idle."""
import json, os, sys, time
H = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, H)
import numpy as np, lightgbm as lgb, onnxruntime as ort
ort.set_default_logger_severity(3)
from sigap.engine import Engine
E = Engine(H + "/models"); E.s.set_providers(["CPUExecutionProvider"]); r = np.random.default_rng(0); n = len(E.F)
def t(f, k):
    f(); a = []
    for _ in range(k): s = time.perf_counter(); f(); a.append((time.perf_counter() - s) * 1e3)
    return {"p50_ms": round(float(np.percentile(a, 50)), 3), "p95_ms": round(float(np.percentile(a, 95)), 3)}
X = r.exponential(50, (512, n)).astype("float32"); o = {}
for b in (1, 512):
    x = X[:b]; k = 1500 if b == 1 else 150
    o[f"LightGBM batch {b}"] = t(lambda: E.b.predict(x, num_threads=1), k); o[f"ONNX batch {b}"] = t(lambda: E.s.run(None, {"x": x}), k)
    o[f"TreeSHAP batch {b}"] = t(lambda: E.b.predict(x, pred_contrib=True, num_threads=1), 300 if b == 1 else 12)
json.dump(o, open(H + "/results/latency.json", "w"), indent=1); print(json.dumps(o, indent=1))
