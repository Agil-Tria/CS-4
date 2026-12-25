"""Hitung MTTD, MTTR, dan salah-tindak dari jejak SIEM + SOAR setelah replay."""
import gzip, json, os, sys
from datetime import datetime
H = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, H)
import numpy as np, pandas as pd, requests
from sigap.common import Privacy
from sigap.siem import ES
K = dict(l.strip().split("=", 1) for l in open(H + "/.env") if "=" in l); es = ES(os.environ.get("ES_URL", "http://127.0.0.1:9200")); pv = Privacy(K["HMAC_KEY"])
T0 = json.load(open(H + "/data/live/run.json"))["t0"]; truth = json.load(open(H + "/data/replay/truth.json")); p = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
get = lambda i, k: [h["_source"] for h in es.search(i, {"size": 10000, "query": {"range": {k: {"gte": int((T0 - 1) * 1000), "format": "epoch_millis"}}}, "sort": [{k: "asc"}]})["hits"]["hits"]]
requests.post(es.u + "/_refresh"); inc, act, st = get("sigap-incidents", "@timestamp"), get("sigap-soar", "@timestamp"), get("sigap-stats", "@timestamp"); rows = []
for t in truth:
    s = pv.pseudo(t["src"]); I = [i for i in inc if i["src_pseudo"] == s]; A = [a for a in act if a["src_pseudo"] == s]; t1 = T0 + t["first_flow"]
    B = [p(a["@timestamp"]) for a in A if a["action"] == "BLOCK" and a["actor"] == "playbook"]; E_ = [p(a["@timestamp"]) for a in A if a["action"] == "ESCALATE"]; d = min((p(i["@timestamp"]) for i in I), default=None)
    r = min(B or E_, default=None)
    rows.append(dict(id=t["id"], kelas=t["kelas"], insiden=len(I), kelas_prediksi="/".join(sorted({i["label"] for i in I})), risiko=max((i["risk"] for i in I), default=None),
                     tindakan="BLOKIR" if B else "ESKALASI" if E_ else "CATAT" if I else "-", MTTD_s=d and round(d - t1, 2), MTTR_s=r and d and round(max(0, r - d), 2)))
R = pd.DataFrame(rows); R.to_csv(H + "/results/e2e.csv", index=False); print(R.to_string())
x = R[R.kelas != "benign"]; ag = lambda v: {"rata": round(float(v.mean()), 2), "median": round(float(v.median()), 2), "min": float(v.min()), "maks": float(v.max()), "n": int(v.count())}
known = {pv.pseudo(t["src"]) for t in truth}; o = [i for i in inc if i["src_pseudo"] not in known]
S = dict(terdeteksi=f"{int((x.insiden > 0).sum())}/{len(x)}", MTTD=ag(x.MTTD_s.astype(float).dropna()), MTTD_non_web=ag(x[x.kelas != "webattack"].MTTD_s.astype(float).dropna()), MTTD_web=ag(x[x.kelas == "webattack"].MTTD_s.astype(float).dropna()),
         MTTR_blokir=ag(x[x.tindakan == "BLOKIR"].MTTR_s.astype(float).dropna()), MTTR_ke_antrean_analis=ag(x[x.tindakan == "ESKALASI"].MTTR_s.astype(float).dropna()),
         host_normal_diblokir=int((R[R.kelas == "benign"].tindakan == "BLOKIR").sum()), host_normal_dieskalasi=int((R[R.kelas == "benign"].tindakan == "ESKALASI").sum()), insiden_background=len(o),
         tier_background={k: int(v) for k, v in pd.Series([i["tier"] for i in o], dtype=object).value_counts().items()}, alur_di_lini_masa=sum(b'"event_type":"flow"' in l for l in gzip.open(H + '/data/replay/timeline.jsonl.gz')), alur_diproses=sum(s["flows"] for s in st), alert_mentah=sum(s["alerts"] for s in st), alert_digabung=sum(s["suppressed"] for s in st),
         insiden_total=len(inc), keterlambatan_maks_ms=round(max([s["lag_ms"] for s in st] or [0]), 1), mesin_ai=requests.get("http://127.0.0.1:8000/metrics").json(), audit=requests.get("http://127.0.0.1:8001/audit/verify", headers={"X-API-Key": K["SOAR_KEY"]}).json())
json.dump(S, open(H + "/results/e2e_summary.json", "w"), indent=1); print(json.dumps(S, indent=1))
