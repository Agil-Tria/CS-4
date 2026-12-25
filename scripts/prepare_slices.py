"""Susun lini masa uji ujung-ke-ujung dari eve.json hari UJI. IP sumber eksternal diganti ke rentang dokumentasi/benchmark.
Pakai: prepare_slices.py <dir_eve> <dir_fitur>"""
import sys, os, gzip, json, glob
sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."), os.path.dirname(os.path.abspath(__file__))]
import orjson, pandas as pd, concurrent.futures as cf
from sigap.features import ts
EVE, FEAT = sys.argv[1:3]
SC = [("FTP-BruteForce", "14-02", "14-02_69.25", 40), ("SSH-Bruteforce", "14-02", "14-02_69.25", 40), ("DoS-Hulk", "16-02", "16-02_69.25-part1", 30),
      ("DoS-SlowHTTPTest", "16-02", "16-02_69.25-part1", 40), ("PortScan-1Mar", "01-03", "01-03_69.13-p3", 40), ("Web-23Feb", "23-02", "23-02_69.28", 75)]
BEN = ["16-02_69.8", "16-02_69.13", "16-02_69.19", "23-02_69.4", "23-02_69.30"]; REP, TOTAL = 3, 170

def scan(f, wins):
    """wins: [(id, t0, t1, src|None)] -> peristiwa mentah per jendela (alur dipilih menurut waktu mulai)."""
    out = {w[0]: [] for w in wins}; ids = {w[0]: set() for w in wins}; http = []
    for l in open(f"{EVE}/{f}/eve.json", "rb"):
        try: e = orjson.loads(l)
        except Exception: continue
        if e["event_type"] == "http":
            t = ts(e["timestamp"])
            for w in wins:
                if w[1] <= t < w[2] + 150 and (w[3] is None or e["src_ip"] == w[3]): http.append((w[0], t, e))
        elif e["event_type"] == "flow":
            t = ts(e["flow"]["start"])
            for w in wins:
                if w[1] <= t < w[2] and (w[3] is None or e["src_ip"] == w[3]): out[w[0]].append(e); ids[w[0]].add(e["flow_id"])
    for i, t, e in http:
        if e["flow_id"] in ids[i]: e["_t"] = t; out[i].append(e)
    return out

if __name__ == "__main__":
    jobs, truth = {}, []
    for n, (sc, d, f, dur) in enumerate(SC):
        x = pd.read_parquet(f"{FEAT}/{d}.parquet", columns=["ts_start", "ts_end", "scenario", "src_ip", "label"]); x = x[x.scenario == sc].sort_values("ts_end")
        if sc.endswith("Force"): x = x.iloc[int(.72 * len(x)):]                      # hanya bagian uji
        if f.endswith("p3"): x = x[x.ts_start > pd.Timestamp("2018-03-01T14:30:00Z").timestamp()]
        st = x.ts_start.sort_values()
        for r in range(REP):
            t0 = float(st.iloc[int(len(st) * (.1 + .35 * r))]) - .001; iid = f"{sc}#{r + 1}"; src = x.src_ip.iloc[0]
            new = (f"172.31.69.{230 + r}" if sc.startswith("Port") else f"203.0.113.{10 + n * 10 + r}")
            jobs.setdefault(f, []).append((iid, t0, t0 + dur, src)); truth.append(dict(id=iid, scenario=sc, kelas=x.label.iloc[0], src=new, at=5 + 20 * r + 4 * n, t0=t0, orig=src))
    for f in BEN:
        x = pd.read_parquet(f"{FEAT}/{f[:5]}.parquet", columns=["ts_start", "dest_ip", "src_ip"]); h = "172.31." + f.split("_")[1]; x = x[x.src_ip == h].ts_start.sort_values()
        t0 = float(x.iloc[len(x) // 2]); jobs.setdefault(f, []).append((f, t0, t0 + TOTAL - 20, None)); truth.append(dict(id=f, scenario="benign", kelas="benign", src=h, at=0, t0=t0, orig=None))
    with cf.ProcessPoolExecutor(3) as ex: ev = {k: v for o in ex.map(scan, jobs, jobs.values()) for k, v in o.items()}
    ext, line, fid = {}, [], {}
    def ip(a, t):
        if t["orig"] and a == t["orig"]: return t["src"]
        if ":" in a or a.startswith(("172.31.", "10.", "192.168.", "169.254.", "224.", "239.", "255.", "0.")): return a
        return ext.setdefault(a, f"198.18.{len(ext) // 250}.{len(ext) % 250 + 1}")
    for t in truth:
        for e in ev[t["id"]]:
            k = fid.setdefault((t["id"], e["flow_id"]), len(fid) + 1); o = {"flow_id": k, "event_type": e["event_type"], "src_ip": ip(e["src_ip"], t), "dest_ip": ip(e["dest_ip"], t)}
            if e["event_type"] == "http":
                h = e.get("http") or {}; at = e["_t"]; o["http"] = {q: h.get(q) for q in ("url", "status", "http_method")}
            else:
                fl, tc = e["flow"], e.get("tcp") or {}; a, b = ts(fl["start"]), ts(fl["end"])
                closed = tc.get("state") == "closed" or bool(tc.get("rst")); at = b if closed or b - a > 60 else b + 10       # alur tak tertutup baru dilaporkan setelah timeout
                o |= {"src_port": e.get("src_port"), "dest_port": e.get("dest_port", 0), "proto": e["proto"], "app_proto": e.get("app_proto"), "flow": {q: fl[q] for q in ("pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient", "state")},
                      "tcp": {q: True for q in ("syn", "ack", "rst", "fin", "psh") if tc.get(q)}, "_rel": [round(a - t["t0"] + t["at"], 6), round(b - t["t0"] + t["at"], 6)]}
            rel = at - t["t0"] + t["at"]
            if rel < TOTAL: line.append((round(rel, 4), 0 if "http" in o else 1, o))
        t["first_flow"] = min([o["_rel"][0] for r_, _, o in line if "_rel" in o and o["src_ip"] == t["src"]] or [t["at"]]); t["events"] = len(ev[t["id"]]); t.pop("orig"); t.pop("t0"); print(t)
    line.sort(key=lambda z: (z[0], z[1])); os.makedirs("data/replay", exist_ok=True)
    with gzip.open("data/replay/timeline.jsonl.gz", "wb", 6) as g:
        for r, _, o in line: g.write(orjson.dumps([r, o]) + b"\n")
    json.dump(truth, open("data/replay/truth.json", "w"), indent=1); print(len(line), "peristiwa,", os.path.getsize("data/replay/timeline.jsonl.gz") // 1000, "KB")
