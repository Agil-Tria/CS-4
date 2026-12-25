"""Lapisan 2 (jalur langsung): ikuti eve.json -> fitur -> mesin AI -> indeks alert ke SIEM."""
import os, queue, threading, time, uuid
import orjson, requests
from .common import MITRE, Privacy, env, iso
from .features import FlowFeaturizer, ts
from .siem import ES

class Throttle:
    """Tekan alert fatigue: 20 alert pertama per (sumber, kelas) per menit utuh, sisanya digabung tiap 2 detik."""
    def __init__(self, keep=20, window=60, flush=2):
        self.keep, self.window, self.flush, self.s = keep, window, flush, {}
    def add(self, a, now):
        k = (a["src_pseudo"], a["label"]); x = self.s.get(k)
        if x is None or now - x["t0"] > self.window: x = self.s[k] = dict(t0=now, n=0, held=x["held"] if x else 0, last=now, a=a)
        x["n"] += 1
        if x["n"] <= self.keep: return a
        x["held"] += 1
        if a["threat_score"] >= x["a"]["threat_score"] or x["held"] == 1: x["a"] = a
    def due(self, now):
        for k, x in list(self.s.items()):
            if x["held"] and now - x["last"] >= self.flush:
                yield {**x["a"], "alert_id": uuid.uuid4().hex, "count": x["held"], "aggregated": True}; x["held"], x["last"] = 0, now
            elif now - x["t0"] > 5 * self.window: del self.s[k]

def tail(path, q, stop):
    while not os.path.exists(path) and not stop.is_set(): time.sleep(.2)
    with open(path, "rb") as f:
        if os.environ.get("FROM_START", "1") != "1": f.seek(0, 2)
        buf, ino = b"", os.fstat(f.fileno()).st_ino
        while not stop.is_set():
            c = f.read(1 << 20)
            if not c:
                try:
                    st = os.stat(path)
                    if st.st_ino != ino or st.st_size < f.tell(): return tail(path, q, stop)   # rotasi log
                except FileNotFoundError: pass
                time.sleep(.02); continue
            *ls, buf = (buf + c).split(b"\n")
            for l in ls:
                if l: q.put(l)          # antrean terbatas = backpressure, data tidak dibuang

def make_alert(m, r, priv, ver):
    now = iso()
    return {"@timestamp": iso(m["ts_end"]), "event_ingested": now, "alert_id": uuid.uuid4().hex, "src_pseudo": priv.pseudo(m["src_ip"]),
            "src_token": priv.seal(m["src_ip"]), "dest_ip": m["dest_ip"], "dest_port": m["dest_port"], "proto": m["proto"], "app_proto": m["app_proto"],
            "threat_score": r["threat_score"], "label": r["label"], "count": 1, "aggregated": False, "model_version": ver,
            "mitre": MITRE[r["label"]]}

def main():
    es = ES(env("ES_URL")); es.wait(); es.setup(); ai = requests.Session(); url = env("AI_URL") + "/predict"
    priv, fz, th, q, stop = Privacy(env("HMAC_KEY"), env("ENC_KEY")), FlowFeaturizer(), Throttle(), queue.Queue(50000), threading.Event()
    threading.Thread(target=tail, args=(env("EVE_FILE"), q, stop), daemon=True).start()
    def score(rows, explain):                         # mesin AI mati sementara: coba lagi, jangan hilangkan data
        for k in range(30):
            try: r = ai.post(url, json={"flows": rows, "explain": explain}, timeout=20); r.raise_for_status(); return r.json()
            except requests.RequestException as ex:
                if k == 29: raise
                print("mesin AI belum merespons:", repr(ex)[:80], flush=True); time.sleep(1)
    n = dict(flows=0, alerts=0, suppressed=0); last = time.time(); bad = 0; lag = 0.0; print("pipeline siap", flush=True)
    while True:
        batch, t0 = [], None
        while len(batch) < 512:                       # micro-batch: maks 512 alur atau 50 ms
            try: l = q.get(timeout=.05 if t0 is None else max(0.001, .05 - (time.time() - t0)))
            except queue.Empty: break
            t0 = t0 or time.time()
            try:
                e = orjson.loads(l); et = e["event_type"]
                if et == "http": fz.on_http(e)
                elif et == "flow": batch.append(fz.on_flow(e))
                if "timestamp" in e: lag = max(lag, time.time() - ts(e["timestamp"]))   # usia peristiwa saat diproses (termasuk antrean)
            except (KeyError, ValueError, orjson.JSONDecodeError) as ex:
                bad += 1
                if bad <= 5: print("baris dilewati:", repr(ex)[:120], flush=True)
            if time.time() - t0 > .05: break
        out = []
        if batch:
            r = score([x for _, x in batch], False); n["flows"] += len(batch)
            for (m, x), p in zip(batch, r["results"]):
                if p["is_alert"]:
                    n["alerts"] += 1; a = th.add({**make_alert(m, p, priv, r["model_version"]), "_x": x}, time.time())
                    if a: out.append(a)
                    else: n["suppressed"] += 1
        out += list(th.due(time.time()))
        if out:                                       # XAI hanya untuk alert yang benar-benar masuk SIEM
            for a, r in zip(out, score([a["_x"] for a in out], True)["results"]): a["explanation"] = r["explanation"]
            out = [("sigap-alerts", a["alert_id"], {k: v for k, v in a.items() if k != "_x"}) for a in out]
        if time.time() - last > 5:
            out.append(("sigap-stats", None, {"@timestamp": iso(), **n, "lag_ms": lag * 1000})); lag = 0.0; n = dict.fromkeys(n, 0); last = time.time()
        es.bulk(out)
if __name__ == "__main__": main()
