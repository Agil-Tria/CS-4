"""Lapisan 4 -> 5: jalankan aturan korelasi SIEM tiap detik, buka/perbarui insiden, panggil SOAR."""
import hashlib, os, time
import requests
from .common import MITRE, env, iso, load_policy
from .policy import risk_score
from .siem import ES

def main():
    es, pol = ES(env("ES_URL")), load_policy(); es.wait(); es.setup()
    s, seen = requests.Session(), {}; s.headers["X-API-Key"] = env("SOAR_KEY"); win = int(os.environ.get("CORR_WINDOW_S", 120)); print("korelator siap", flush=True)
    while True:
        t = time.time()
        try:
            for g in es.correlate(win):
                k = (g["src_pseudo"], g["label"]); o = seen.get(k)
                if o is None or t - o["last"] > win:
                    o = seen[k] = dict(id="INC-" + hashlib.sha256(f"{k}{g['first_alert']}".encode()).hexdigest()[:10], created=iso(), risk=-1, last=t)
                o["last"] = t; risk = risk_score(pol, g["max_score"], g["alerts"], g["dest_ip"])
                if risk <= o["risk"]: continue                      # kirim hanya jika risiko naik
                d = dict(incident_id=o["id"], risk=risk, mitre=MITRE[g["label"]], **g)
                r = s.post(env("SOAR_URL") + "/webhook/incident", json=d, timeout=10); r.raise_for_status(); o["risk"] = risk
                d.pop("src_token"); es.put("sigap-incidents", o["id"], {"@timestamp": o["created"], "updated": iso(), "tier": r.json()["tier"], **d})
        except (requests.RequestException, RuntimeError) as e: print("korelasi tertunda:", repr(e)[:150], flush=True)
        time.sleep(max(0, 1 - (time.time() - t)))
if __name__ == "__main__": main()
