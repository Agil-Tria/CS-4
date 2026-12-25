import hashlib, hmac, os, yaml
from datetime import datetime, timezone
from cryptography.fernet import Fernet

MITRE = {  # kelas model -> teknik MITRE ATT&CK (Enterprise)
    "bruteforce": {"tactic": "TA0006 Credential Access", "technique_id": "T1110", "technique": "Brute Force"},
    "dos": {"tactic": "TA0040 Impact", "technique_id": "T1499", "technique": "Endpoint Denial of Service"},
    "portscan": {"tactic": "TA0007 Discovery", "technique_id": "T1046", "technique": "Network Service Discovery"},
    "webattack": {"tactic": "TA0001 Initial Access", "technique_id": "T1190", "technique": "Exploit Public-Facing Application"},
}

def env(k, d=None):
    v = os.environ.get(k, d)
    if v is None:
        raise SystemExit(f"Variabel lingkungan {k} wajib diisi (lihat .env.example)")
    return v

def iso(t=None):
    d = datetime.fromtimestamp(t, timezone.utc) if t is not None else datetime.now(timezone.utc)
    return d.isoformat(timespec="milliseconds")

def load_policy(p=None):
    p = p or os.environ.get("POLICY_FILE") or os.path.join(os.path.dirname(__file__), "..", "config", "policy.yaml")
    with open(p) as f:
        return yaml.safe_load(f)

class Privacy:
    """UU PDP 27/2022: SIEM hanya menyimpan pseudonim + token terenkripsi.
    Hanya SOAR (pemegang ENC_KEY) yang dapat memulihkan IP untuk pemblokiran."""
    def __init__(self, hmac_key: str, enc_key: str | None = None):
        self.k = hmac_key.encode(); self.f = Fernet(enc_key.encode()) if enc_key else None
    def pseudo(self, ip): return "ip-" + hmac.new(self.k, ip.encode(), hashlib.sha256).hexdigest()[:16]
    def seal(self, ip): return self.f.encrypt(ip.encode()).decode()
    def unseal(self, tok): return self.f.decrypt(tok.encode()).decode()
