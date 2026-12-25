"""Agen firewall di gateway: hanya block/unblock/list satu IPv4 valid. Backend ipset+iptables, TTL juga ditegakkan kernel."""
import hmac, ipaddress, os, subprocess
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

def run(*a, ok=False):
    r = subprocess.run(a, capture_output=True, text=True)
    if r.returncode and not ok: raise HTTPException(500, r.stderr.strip()[:200])
    return r
class B(BaseModel):
    ip: str; ttl: int = Field(900, ge=1, le=86400)

def create_app():
    dry, key = os.environ.get("ENFORCER_MODE", "ipset") == "dry-run", os.environ["ENFORCER_KEY"]; mem = {}; app = FastAPI(title="SIGAP Enforcer")
    if not dry:
        run("ipset", "create", "sigap_block", "hash:ip", "timeout", "900", "-exist")
        for ch in ("INPUT", "FORWARD"):
            r = (ch, "-m", "set", "--match-set", "sigap_block", "src", "-j", "DROP")
            if run("iptables", "-C", *r, ok=True).returncode: run("iptables", "-I", *r)
    def auth(x_api_key: str = Header("")):
        if not hmac.compare_digest(x_api_key, key): raise HTTPException(401, "kunci API salah")
    def v4(ip):
        try: return str(ipaddress.IPv4Address(ip))
        except ValueError: raise HTTPException(422, "IPv4 tidak valid")
    @app.post("/block", dependencies=[Depends(auth)])
    def block(b: B):
        ip = v4(b.ip); mem[ip] = b.ttl
        if not dry: run("ipset", "add", "sigap_block", ip, "timeout", str(b.ttl), "-exist")
        return {"blocked": ip}
    @app.post("/unblock", dependencies=[Depends(auth)])
    def unblock(b: B):
        ip = v4(b.ip); mem.pop(ip, None)
        if not dry: run("ipset", "del", "sigap_block", ip, "-exist")
        return {"unblocked": ip}
    @app.get("/list", dependencies=[Depends(auth)])
    def ls(): return {"mode": "dry-run", "ips": list(mem)} if dry else {"mode": "ipset", "ips": [l.split()[0] for l in run("ipset", "list", "sigap_block").stdout.split("Members:")[1].strip().splitlines() if l]}
    @app.get("/health")
    def health(): return {"status": "ok"}
    return app
