import json, os, subprocess, sys, time, requests
from datetime import datetime
U = "http://127.0.0.1:9200/"; q = lambda i, b: [h["_source"] for h in requests.post(U + i + "/_search", json=b).json()["hits"]["hits"]]
C = {"BLOCK": "\033[1;31m", "ESCALATE": "\033[1;33m", "LOG": "\033[0;37m"}; Z = "\033[0m"; H = "\033[1;36m"; jam = lambda s: datetime.fromisoformat(s).strftime("%H:%M:%S")
if sys.argv[1] == "aksi":       # umpan tindakan SOAR langsung
    seen = set(); print(H + "waktu     tindakan   kelas        risiko  sumber (pseudonim)     alasan" + Z, flush=True)
    while True:
        for d in requests.post(U + "sigap-soar/_search", json={"size": 500, "sort": ["@timestamp"]}).json()["hits"]["hits"]:
            if d["_id"] not in seen:
                seen.add(d["_id"]); a = d["_source"]; print(f"{jam(a['@timestamp'])}  {C.get(a['action'], '')}{a['action']:<9}{Z}  {a['label']:<11}  {a['risk']:>5}   {a['src_pseudo']}    {a['reason'][:70]}", flush=True)
        time.sleep(.7)
if sys.argv[1] == "alert":
    a = q("sigap-alerts", {"size": 1, "sort": ["event_ingested"], "query": {"bool": {"filter": [{"term": {"label": "bruteforce"}}, {"term": {"app_proto": "ssh"}}, {"term": {"dest_ip": "172.31.69.25"}}, {"range": {"threat_score": {"gte": .99}}}]}}})[0]
    end = a["@timestamp"][:23]
    raw = next(o for o in map(json.loads, (l for l in open("data/live/eve.json") if '"dest_port": 22,' in l and end in l)) if o["event_type"] == "flow")
    print(H + "1. Log mentah Suricata (eve.json)" + Z); print(json.dumps({k: raw[k] for k in ("timestamp", "event_type", "src_ip", "dest_ip", "dest_port", "app_proto")})); print("  flow:", json.dumps({k: raw["flow"][k] for k in ("pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient", "state")}))
    print("\n" + H + "2. Alert di SIEM (sigap-alerts)" + Z)
    for k in ("event_ingested", "src_pseudo", "threat_score", "label"): print(f"  {k:<15}{a[k]}")
    print(f"  {'mitre':<15}{a['mitre']['technique_id']} {a['mitre']['technique']} ({a['mitre']['tactic']})\n  penjelasan (SHAP):")
    for e in a["explanation"]: print(f"    {e['feature']:<18} nilai {e['value']:<8g} pengaruh {e['shap']:+.2f}")
    s = q("sigap-soar", {"size": 1, "sort": ["@timestamp"], "query": {"term": {"src_pseudo": a["src_pseudo"]}}})[0]
    print("\n" + H + "3. Tindakan SOAR (sigap-soar)" + Z); print("  " + json.dumps({k: s[k] for k in ("@timestamp", "incident_id", "action", "actor", "risk")})); print("  alasan:", s["reason"])
if sys.argv[1] == "evaluasi":
    subprocess.run([sys.executable, "scripts/evaluate_e2e.py"], stdout=subprocess.DEVNULL, check=True); import pandas as pd
    d = pd.read_csv("results/e2e.csv"); J = json.load(open("results/e2e_summary.json")); print(H + f"{'sumber':<21}{'kelas':<12}{'tindakan':<10}{'MTTD (s)':>9}{'MTTR (s)':>10}" + Z)
    f = lambda v: "-" if pd.isna(v) else f"{v:.2f}"
    for r in d.itertuples(): print(f"{r.id if r.kelas != 'benign' else 'normal ' + r.id[6:]:<21}{r.kelas:<12}{r.tindakan:<10}{f(r.MTTD_s) if r.kelas != 'benign' else '-':>9}{f(r.MTTR_s):>10}")
    print(f"\n{H}Terdeteksi{Z} {J['terdeteksi']}   {H}MTTD{Z} rata-rata {J['MTTD']['rata']} s, median {J['MTTD']['median']} s   {H}MTTR blokir{Z} {J['MTTR_blokir']['rata']} s")
    print(f"{H}Host normal diblokir{Z} {J['host_normal_diblokir']}   {H}Alur diproses{Z} {J['alur_diproses']:,} dari {J['alur_di_lini_masa']:,}   {H}Insiden{Z} {J['insiden_total']}")
