"""eve.json -> tabel fitur berlabel (satu parquet per hari)."""
import sys, glob, os, collections, array
from datetime import datetime, timezone
import concurrent.futures as cf
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import orjson, numpy as np, pandas as pd
from sigap.features import FlowFeaturizer, FEATURES, ts
from sigap.labels import label

def day_job(a):
    day, files, out = a
    ev, http = [], collections.defaultdict(list)
    for i, f in enumerate(files):
        for l in open(f, "rb"):
            try: e = orjson.loads(l)
            except Exception: continue
            k = (e["flow_id"], i)
            if e["event_type"] == "http":
                h = e.get("http") or {}
                http[k].append({"flow_id": k, "http": {x: h.get(x) for x in ("url", "status", "http_method")}})
            elif e["event_type"] == "flow":
                ev.append((ts(e["flow"]["end"]), i, l))   # simpan byte mentah: hemat memori
    ev.sort(key=lambda x: x[0])
    fz, metas, X = FlowFeaturizer(), [], array.array("f")
    ev.reverse()
    while ev:
        _, i, l = ev.pop(); e = orjson.loads(l); e["flow_id"] = (e["flow_id"], i)
        for h in http.pop(e["flow_id"], ()): fz.on_http(h)
        m, x = fz.on_flow(e)
        d = datetime.fromtimestamp(m["ts_start"], timezone.utc).strftime("%Y-%m-%d")
        c, s = label(d, m["src_ip"], m["dest_ip"])
        metas.append((str(m["flow_id"][0]), m["ts_start"], m["ts_end"], m["src_ip"], m["dest_ip"], m["dest_port"], m["proto"], m["app_proto"], d, c, s))
        X.extend(x[k] for k in FEATURES)
    df = pd.concat([pd.DataFrame(metas, columns=["flow_id", "ts_start", "ts_end", "src_ip", "dest_ip", "dest_port", "proto", "app_proto", "day", "label", "scenario"]),
                    pd.DataFrame(np.frombuffer(X, dtype="float32").reshape(-1, len(FEATURES)), columns=FEATURES)], axis=1)
    df.to_parquet(f"{out}/{day}.parquet"); return day, len(df), df.groupby(["label", "scenario"]).size().to_dict()

if __name__ == "__main__":
    src, out = sys.argv[1:3]; os.makedirs(out, exist_ok=True)
    g = collections.defaultdict(list)
    for f in sorted(glob.glob(src + "/*/eve.json")): g[f.split("/")[-2].split("_")[0]].append(f)
    only = sys.argv[3:]
    jobs = [(d, fs, out) for d, fs in g.items() if not only or d in only]
    with cf.ProcessPoolExecutor(3) as ex:
        for r in ex.map(day_job, jobs): print(*r, flush=True)
