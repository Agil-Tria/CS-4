"""Lapisan 5 - SOAR: respons bertingkat, HITL, whitelist, rollback, dan jejak audit berantai-hash."""
import hashlib, hmac, json, os, sqlite3, threading, time
import requests
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from .common import Privacy, env, iso, load_policy
from .policy import decide
from .siem import ES

TIER = {"BLOCK": "BLOCKED", "REJECT": "REJECTED", "ROLLBACK": "ROLLED_BACK"}   # aksi -> status insiden di SIEM

class Incident(BaseModel):
    incident_id: str; src_pseudo: str; src_token: str; label: str; alerts: int; max_score: float; risk: float
    dest_ip: list[str] = []; top_features: list[str] = []; mitre: dict = {}; first_alert: str | None = None
class Decision(BaseModel):
    analyst: str; reason: str = ""

class Store:
    def __init__(self, path):
        self.c = sqlite3.connect(path, check_same_thread=False); self.l = threading.RLock()
        self.c.executescript("""CREATE TABLE IF NOT EXISTS inc(id TEXT PRIMARY KEY, st TEXT, body TEXT, ts REAL);
          CREATE TABLE IF NOT EXISTS blk(ip TEXT PRIMARY KEY, inc TEXT, exp REAL, auto INT, ts REAL);
          CREATE TABLE IF NOT EXISTS audit(n INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT, prev TEXT, h TEXT);"""); self.c.commit()
    def q(self, s, *a):
        with self.l: r = self.c.execute(s, a).fetchall(); self.c.commit(); return r
    def audit(self, rec):
        with self.l:
            p = self.q("SELECT h FROM audit ORDER BY n DESC LIMIT 1"); p = p[0][0] if p else "0" * 64; b = json.dumps(rec, sort_keys=True)
            self.q("INSERT INTO audit(body,prev,h) VALUES(?,?,?)", b, p, hashlib.sha256((p + b).encode()).hexdigest())
    def verify(self):
        p = "0" * 64
        for n, b, pv, h in self.q("SELECT n,body,prev,h FROM audit ORDER BY n"):
            if pv != p or hashlib.sha256((p + b).encode()).hexdigest() != h: return {"valid": False, "rusak_di": n}
            p = h
        return {"valid": True, "entri": self.q("SELECT COUNT(*) FROM audit")[0][0]}

def create_app():
    key, pol = env("SOAR_KEY"), load_policy(); priv = Privacy(env("HMAC_KEY"), env("ENC_KEY")); db = Store(os.environ.get("SOAR_DB", "/data/soar.db"))
    es = ES(env("ES_URL")) if os.environ.get("ES_URL") else None; fw, fk = env("ENFORCER_URL"), env("ENFORCER_KEY"); app = FastAPI(title="SIGAP SOAR"); lk = threading.RLock()
    def auth(x_api_key: str = Header("")):
        if not hmac.compare_digest(x_api_key, key): raise HTTPException(401, "kunci API salah")
    def rec(action, actor, i, reason):
        r = {"@timestamp": iso(), "incident_id": i["incident_id"], "src_pseudo": i["src_pseudo"], "action": action, "actor": actor, "reason": reason, "risk": i["risk"], "label": i["label"]}
        db.audit(r)
        if es:
            try:
                es.put("sigap-soar", None, r)
                if action in TIER: es.set_tier(i["incident_id"], TIER[action])
            except Exception as e: print("SIEM tidak menerima log SOAR:", repr(e)[:100], flush=True)
    def fwcall(op, ip, **kw):
        r = requests.post(f"{fw}/{op}", json={"ip": ip, **kw}, headers={"X-API-Key": fk}, timeout=5); r.raise_for_status()
    def block(i, ip, actor, reason):
        ttl = pol["guards"]["block_ttl_s"]; fwcall("block", ip, ttl=ttl)
        db.q("REPLACE INTO blk VALUES(?,?,?,?,?)", ip, i["incident_id"], time.time() + ttl, int(actor == "playbook"), time.time())
        db.q("UPDATE inc SET st='BLOCKED' WHERE id=?", i["incident_id"]); rec("BLOCK", actor, i, f"{reason}; TTL {ttl}s")
    def unblock(ip, actor, reason):
        r = db.q("SELECT i.body FROM blk b JOIN inc i ON i.id=b.inc WHERE b.ip=?", ip)
        if not r: raise HTTPException(404, "IP tidak sedang diblokir")
        fwcall("unblock", ip); db.q("DELETE FROM blk WHERE ip=?", ip); i = json.loads(r[0][0])
        db.q("UPDATE inc SET st='ROLLED_BACK' WHERE id=?", i["incident_id"]); rec("ROLLBACK", actor, i, reason)

    @app.post("/webhook/incident", dependencies=[Depends(auth)])
    def hook(b: Incident):
        i = b.model_dump(); ip = priv.unseal(b.src_token)
        with lk:
            o = db.q("SELECT st FROM inc WHERE id=?", b.incident_id); st = o[0][0] if o else None
            if st in ("BLOCKED", "REJECTED", "ROLLED_BACK"): return {"tier": st, "reason": "keputusan sebelumnya berlaku"}   # keputusan analis dihormati
            if db.q("SELECT 1 FROM blk WHERE ip=?", ip): return {"tier": "BLOCKED", "reason": "sumber sudah diblokir"}
            n = db.q("SELECT COUNT(*) FROM blk WHERE auto=1 AND ts>?", time.time() - 60)[0][0]
            tier, why = decide(pol, ip, b.risk, b.alerts, n)
            db.q("REPLACE INTO inc VALUES(?,?,?,?)", b.incident_id, {"LOG": "LOGGED", "ESCALATE": "PENDING", "BLOCK": "BLOCKING"}[tier], json.dumps(i), time.time())
            if tier == "BLOCK":
                try: block(i, ip, "playbook", why); return {"tier": "BLOCKED", "reason": why}
                except requests.RequestException as e:            # firewall gagal -> manusia
                    tier, why = "ESCALATE", f"firewall gagal: {type(e).__name__}"; db.q("UPDATE inc SET st='PENDING' WHERE id=?", b.incident_id)
            if tier == "LOG" and st is None or tier == "ESCALATE" and st != "PENDING": rec(tier, "playbook", i, why)
            return {"tier": {"LOG": "LOGGED", "ESCALATE": "PENDING"}[tier], "reason": why}
    def pend(iid):
        r = db.q("SELECT st,body FROM inc WHERE id=?", iid)
        if not r: raise HTTPException(404, "insiden tidak ada")
        if r[0][0] != "PENDING": raise HTTPException(409, f"status sudah {r[0][0]}")
        return json.loads(r[0][1])
    @app.get("/pending", dependencies=[Depends(auth)])
    def pending(): return [{k: v for k, v in json.loads(b).items() if k != "src_token"} for b, in db.q("SELECT body FROM inc WHERE st='PENDING' ORDER BY ts DESC")]
    @app.post("/incidents/{iid}/approve", dependencies=[Depends(auth)])
    def approve(iid: str, d: Decision):
        with lk: i = pend(iid); block(i, priv.unseal(i["src_token"]), f"analis:{d.analyst}", d.reason or "disetujui"); return {"tier": "BLOCKED"}
    @app.post("/incidents/{iid}/reject", dependencies=[Depends(auth)])
    def reject(iid: str, d: Decision):
        with lk: i = pend(iid); db.q("UPDATE inc SET st='REJECTED' WHERE id=?", iid); rec("REJECT", f"analis:{d.analyst}", i, d.reason or "false positive"); return {"tier": "REJECTED"}
    @app.post("/incidents/{iid}/rollback", dependencies=[Depends(auth)])
    def rollback(iid: str, d: Decision):
        with lk:
            r = db.q("SELECT ip FROM blk WHERE inc=?", iid)
            if not r: raise HTTPException(404, "tidak ada blokir aktif")
            unblock(r[0][0], f"analis:{d.analyst}", d.reason or "rollback manual"); return {"tier": "ROLLED_BACK"}
    @app.get("/audit", dependencies=[Depends(auth)])
    def audit(): return [json.loads(b) | {"hash": h} for b, h in db.q("SELECT body,h FROM audit ORDER BY n")]
    @app.get("/audit/verify", dependencies=[Depends(auth)])
    def verify(): return db.verify()
    @app.get("/health")
    def health(): return {"status": "ok"}
    @app.get("/console", response_class=HTMLResponse)
    def console(): return open(os.path.join(os.path.dirname(__file__), "console.html"), encoding="utf-8").read()
    def expire():
        while True:
            time.sleep(1)
            for ip, in db.q("SELECT ip FROM blk WHERE exp<?", time.time()):
                try:
                    with lk: unblock(ip, "playbook", "TTL habis")
                except Exception as e: print("rollback tertunda:", repr(e)[:100], flush=True)
    threading.Thread(target=expire, daemon=True).start(); return app
