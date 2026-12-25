"""Buat data view + dasbor SOC di Kibana lewat API saved objects."""
import json, os, requests
K = os.environ.get("KIBANA_URL", "http://127.0.0.1:5601"); s = requests.Session(); s.headers["kbn-xsrf"] = "1"
def so(t, i, a, refs=()):
    r = s.post(f"{K}/api/saved_objects/{t}/{i}?overwrite=true", json={"attributes": a, "references": list(refs)}, timeout=60); r.raise_for_status()
DV = {"alerts": ("sigap-alerts", "event_ingested"), "inc": ("sigap-incidents", "@timestamp"), "soar": ("sigap-soar", "@timestamp")}
for i, (t, f) in DV.items(): so("index-pattern", i, {"title": t, "timeFieldName": f})
def vis(i, title, typ, dv, aggs, params):
    so("visualization", i, {"title": title, "uiStateJSON": "{}", "visState": json.dumps({"title": title, "type": typ, "aggs": aggs, "params": params}),
       "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": [], "indexRefName": "r"})}}, [{"name": "r", "type": "index-pattern", "id": dv}])
A = lambda i, t, sc, **p: {"id": str(i), "enabled": True, "type": t, "schema": sc, "params": p}
T = lambda i, f, sc, n=10, o="1", **k: A(i, "terms", sc, field=f, size=n, order="desc", orderBy=o, **k)
tbl = {"perPage": 8, "showPartialRows": False, "showMetricsAtAllLevels": False, "showTotal": False, "totalFunc": "sum"}
pie = {"type": "pie", "addTooltip": True, "legendDisplay": "show", "legendPosition": "right", "isDonut": True, "labels": {"show": True, "values": True, "last_level": True, "truncate": 100}}
S1 = A(1, "sum", "metric", field="count", customLabel="Alur berbahaya")
vis("v1", "Alur berbahaya menurut kelas", "pie", "alerts", [S1, T(2, "label", "segment")], pie)
vis("v2", "Insiden menurut tingkat respons", "pie", "inc", [A(1, "count", "metric"), T(2, "tier", "segment")], pie)
vis("v3", "Alur berbahaya per waktu", "histogram", "alerts", [S1, A(2, "date_histogram", "segment", field="event_ingested", interval="auto", min_doc_count=1), T(3, "label", "group")],
    {"type": "histogram", "addLegend": True, "legendPosition": "right", "addTooltip": True, "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"label": "Alur", "id": "1"}, "valueAxis": "V"}],
     "categoryAxes": [{"id": "C", "type": "category", "position": "bottom", "show": True, "scale": {"type": "linear"}, "labels": {"show": True}, "title": {}}],
     "valueAxes": [{"id": "V", "name": "L", "type": "value", "position": "left", "show": True, "scale": {"type": "square root", "mode": "normal"}, "labels": {"show": True}, "title": {"text": "Alur (skala akar)"}}]})
vis("v4", "Pemetaan MITRE ATT&CK", "table", "inc", [A(1, "count", "metric", customLabel="Insiden"), T(2, "mitre.tactic", "bucket", customLabel="Taktik"), T(3, "mitre.technique_id", "bucket", customLabel="Teknik"), T(5, "mitre.technique", "bucket", customLabel="Nama")], tbl)
vis("v5", "Insiden berisiko tertinggi", "table", "inc", [A(1, "max", "metric", field="risk", customLabel="Risiko"), T(2, "incident_id", "bucket", 30, customLabel="Insiden"), T(3, "src_pseudo", "bucket", 1, customLabel="Sumber (pseudonim)"), T(4, "label", "bucket", 1, customLabel="Kelas"), T(5, "tier", "bucket", 1, customLabel="Respons")], tbl)
vis("v6", "Fitur pemicu utama (XAI)", "table", "alerts", [A(1, "count", "metric", customLabel="Alert"), T(2, "explanation.feature", "bucket", 12, customLabel="Fitur")], tbl)
vis("v7", "Tindakan SOAR", "table", "soar", [A(1, "count", "metric", customLabel="Jumlah"), T(2, "action", "bucket", customLabel="Aksi"), T(3, "actor", "bucket", customLabel="Pelaku"), T(4, "label", "bucket", customLabel="Kelas")], tbl)
G = [("v3", 0, 0, 24, 12), ("v1", 24, 0, 12, 12), ("v2", 36, 0, 12, 12), ("v5", 0, 12, 30, 15), ("v4", 30, 12, 18, 15), ("v7", 0, 27, 24, 13), ("v6", 24, 27, 24, 13)]
so("dashboard", "sigap", {"title": "SIGAP – Dasbor SOC", "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now", "optionsJSON": json.dumps({"useMargins": True}),
   "panelsJSON": json.dumps([{"version": "8.17.0", "type": "visualization", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": i}, "panelIndex": i, "embeddableConfig": {}, "panelRefName": "p_" + i} for i, x, y, w, h in G]),
   "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}, [{"name": "p_" + g[0], "type": "visualization", "id": g[0]} for g in G])
print(K + "/app/dashboards#/view/sigap")
