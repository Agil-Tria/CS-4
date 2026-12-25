"""Lapisan 4 - klien Elasticsearch, skema indeks, dan kueri korelasi."""
import json, time, requests
KW, D, FL, I = {"type": "keyword"}, {"type": "date"}, {"type": "float"}, {"type": "integer"}
MITRE_MAP = {"properties": {"tactic": KW, "technique_id": KW, "technique": KW}}
MAPS = {
 "sigap-alerts": {"@timestamp": D, "event_ingested": D, "alert_id": KW, "src_pseudo": KW, "src_token": {"type": "keyword", "index": False, "doc_values": False},
   "dest_ip": KW, "dest_port": I, "proto": KW, "app_proto": KW, "threat_score": FL, "label": KW, "count": I, "aggregated": {"type": "boolean"},
   "model_version": KW, "mitre": MITRE_MAP, "explanation": {"properties": {"feature": KW, "value": FL, "shap": FL}}},
 "sigap-incidents": {"@timestamp": D, "updated": D, "incident_id": KW, "src_pseudo": KW, "label": KW, "alerts": I, "max_score": FL, "risk": FL,
   "tier": KW, "dest_ip": KW, "mitre": MITRE_MAP, "top_features": KW, "first_alert": D},
 "sigap-soar": {"@timestamp": D, "incident_id": KW, "src_pseudo": KW, "action": KW, "actor": KW, "reason": {"type": "text"}, "risk": FL, "label": KW},
 "sigap-stats": {"@timestamp": D, "flows": I, "alerts": I, "suppressed": I, "lag_ms": FL},
}
class ES:
    def __init__(self, url, auth=None):
        self.u, self.s = url.rstrip("/"), requests.Session(); self.s.auth = auth
    def wait(self, n=120):
        for _ in range(n):
            try:
                if self.s.get(self.u + "/_cluster/health?wait_for_status=yellow&timeout=1s", timeout=5).ok: return
            except requests.RequestException: pass
            time.sleep(1)
        raise SystemExit("Elasticsearch tidak siap")
    def setup(self):
        for n, p in MAPS.items():
            r = self.s.put(f"{self.u}/{n}", json={"settings": {"number_of_replicas": 0, "refresh_interval": "1s"}, "mappings": {"dynamic": False, "properties": p}}, timeout=30)
            if not r.ok and "resource_already_exists" not in r.text: raise RuntimeError(r.text)
    def bulk(self, items):
        """items: [(indeks, id|None, dok)]"""
        if not items: return
        b = "".join(json.dumps({"index": {"_index": i, **({"_id": d} if d else {})}}) + "\n" + json.dumps(x) + "\n" for i, d, x in items)
        r = self.s.post(self.u + "/_bulk", data=b, headers={"Content-Type": "application/x-ndjson"}, timeout=30); r.raise_for_status()
        if r.json()["errors"]: raise RuntimeError(str([x for x in r.json()["items"] if x["index"].get("error")][:2]))
    def put(self, i, d, x): self.bulk([(i, d, x)])
    def set_tier(self, incident_id, tier):
        """Selaraskan status insiden setelah keputusan SOAR/analis (404 = korelator belum menulis; ia akan menulis status yang sama)."""
        r = self.s.post(f"{self.u}/sigap-incidents/_update/{incident_id}?retry_on_conflict=3", json={"doc": {"tier": tier}}, timeout=10)
        if r.status_code != 404: r.raise_for_status()
    def search(self, i, q):
        r = self.s.post(f"{self.u}/{i}/_search", json=q, timeout=30); r.raise_for_status(); return r.json()
    def correlate(self, window_s=120):
        """Aturan korelasi SIEM: kelompokkan alert per (sumber, kelas) dalam jendela geser."""
        q = {"size": 0, "query": {"range": {"event_ingested": {"gte": f"now-{window_s}s"}}},
             "aggs": {"g": {"multi_terms": {"terms": [{"field": "src_pseudo"}, {"field": "label"}], "size": 1000},
                            "aggs": {"n": {"sum": {"field": "count"}}, "mx": {"max": {"field": "threat_score"}}, "first": {"min": {"field": "event_ingested"}},
                                     "dst": {"terms": {"field": "dest_ip", "size": 5}}, "why": {"terms": {"field": "explanation.feature", "size": 5}},
                                     "tok": {"top_hits": {"size": 1, "_source": ["src_token"]}}}}}}
        for b in self.search("sigap-alerts", q)["aggregations"]["g"]["buckets"]:
            yield dict(src_pseudo=b["key"][0], label=b["key"][1], alerts=int(b["n"]["value"]), max_score=b["mx"]["value"], first_alert=b["first"]["value_as_string"],
                       dest_ip=[x["key"] for x in b["dst"]["buckets"]], top_features=[x["key"] for x in b["why"]["buckets"]],
                       src_token=b["tok"]["hits"]["hits"][0]["_source"]["src_token"])
