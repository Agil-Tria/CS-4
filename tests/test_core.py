import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sigap import policy
from sigap.common import Privacy, load_policy
from sigap.features import FEATURES, FlowFeaturizer, decode_url
P = load_policy()

def flow(i, src="203.0.113.9", dst="172.31.69.25", port=80, sec=0, **k):
    t = f"2018-02-16T12:{sec // 60:02d}:{sec % 60:02d}.000000+0000"
    return {"flow_id": i, "event_type": "flow", "src_ip": src, "dest_ip": dst, "dest_port": port, "proto": "TCP", "app_proto": k.get("app", "http"),
            "flow": dict(start=t, end=t, pkts_toserver=5, pkts_toclient=4, bytes_toserver=600, bytes_toclient=900), "tcp": {"syn": True, "ack": True}}

def test_fitur_lengkap_dan_jendela():
    fz = FlowFeaturizer()
    for i in range(30): m, x = fz.on_flow(flow(i, port=i + 1, sec=i))
    assert set(x) == set(FEATURES) and x["w60_ports"] == 30 and x["w10_flows"] == 11
    m, x = fz.on_flow(flow(99, sec=1000)); assert x["w60_flows"] == 1 and x["w300_ports"] == 1   # jendela kedaluwarsa

def test_http_diagregasi_dan_normalisasi():
    fz = FlowFeaturizer()
    fz.on_http({"flow_id": 1, "http": {"url": "/cari?q=buku+select+murah", "status": 200, "http_method": "GET"}})
    fz.on_http({"flow_id": 1, "http": {"url": "/x", "status": 404, "http_method": "POST"}})
    _, x = fz.on_flow(flow(1)); assert x["http_n"] == 2 and x["http_4xx"] == 1 and x["http_post"] == 1
    assert decode_url("a%2527b") == "a'b" and not fz.http

def test_tingkat_respons():
    ip = "203.0.113.9"
    assert policy.decide(P, ip, 40, 1)[0] == "LOG" and policy.decide(P, ip, 70, 9)[0] == "ESCALATE" and policy.decide(P, ip, 95, 9)[0] == "BLOCK"
    assert policy.decide(P, ip, 95, 2)[0] == "ESCALATE"            # bukti kurang
    assert policy.decide(P, "172.31.69.24", 99, 500)[0] == "ESCALATE"  # whitelist
    assert policy.decide(P, ip, 95, 9, recent_auto_blocks=30)[0] == "ESCALATE"  # pemutus arus
    assert policy.risk_score(P, 1.0, 1, ["172.31.69.25"]) < P["tiers"]["block"]

def test_privasi():
    p = Privacy("k1", Fernet.generate_key().decode()); t = p.seal("203.0.113.9")
    assert "203.0.113" not in t + p.pseudo("203.0.113.9") and p.unseal(t) == "203.0.113.9" and p.pseudo("1.1.1.1") != Privacy("k2").pseudo("1.1.1.1")

@pytest.fixture
def soar(tmp_path, monkeypatch):
    import sigap.enforcer as en, sigap.soar as so
    ek = Fernet.generate_key().decode()
    for k, v in dict(SOAR_KEY="s", ENFORCER_KEY="e", ENFORCER_MODE="dry-run", HMAC_KEY="h", ENC_KEY=ek, SOAR_DB=str(tmp_path / "s.db"), ENFORCER_URL="http://fw").items(): monkeypatch.setenv(k, v)
    monkeypatch.delenv("ES_URL", raising=False); fw = TestClient(en.create_app()); state = {"mati": False}
    def post(u, json=None, headers=None, timeout=None):
        if state["mati"]: raise so.requests.ConnectionError("mati")
        return fw.post(u.replace("http://fw", ""), json=json, headers=headers)
    monkeypatch.setattr(so.requests, "post", post); c = TestClient(so.create_app(), headers={"X-API-Key": "s"}); pv = Privacy("h", ek)
    def inc(i, ip, risk, n=50): return c.post("/webhook/incident", json=dict(incident_id=i, src_pseudo=pv.pseudo(ip), src_token=pv.seal(ip), label="dos", alerts=n, max_score=.99, risk=risk)).json()["tier"]
    return c, inc, lambda: fw.get("/list", headers={"X-API-Key": "e"}).json()["ips"], state

def test_siklus_soar(soar):
    c, inc, ips, st = soar; A = {"analyst": "uji"}
    assert inc("I1", "203.0.113.1", 95) == "BLOCKED" and ips() == ["203.0.113.1"]
    assert c.post("/incidents/I1/rollback", json=A).status_code == 200 and ips() == []
    assert inc("I1", "203.0.113.1", 99) == "ROLLED_BACK" and ips() == []       # keputusan analis tidak ditimpa
    assert inc("I2", "203.0.113.2", 70) == "PENDING" and ips() == [] and c.post("/incidents/I2/approve", json=A).json()["tier"] == "BLOCKED"
    assert c.post("/incidents/I2/approve", json=A).status_code == 409
    assert inc("I3", "172.31.69.24", 99) == "PENDING" and c.post("/incidents/I3/reject", json=A).json()["tier"] == "REJECTED"
    assert [a["action"] for a in c.get("/audit").json()][:2] == ["BLOCK", "ROLLBACK"]
    st["mati"] = True; assert inc("I4", "203.0.113.4", 95) == "PENDING"         # firewall gagal -> manusia
    assert "src_token" not in str(c.get("/pending").json()) and "203.0.113" not in str(c.get("/audit").json())
    assert c.get("/audit/verify").json()["valid"] and c.get("/audit", headers={"X-API-Key": "x"}).status_code == 401
