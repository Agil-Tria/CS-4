"""Buat .env berisi kunci acak (hanya bila belum ada)."""
import base64, os, secrets
p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env")
if os.path.exists(p): raise SystemExit(".env sudah ada, tidak ditimpa")
with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
    f.write(f"HMAC_KEY={secrets.token_hex(32)}\nENC_KEY={base64.urlsafe_b64encode(os.urandom(32)).decode()}\nSOAR_KEY={secrets.token_hex(16)}\nENFORCER_KEY={secrets.token_hex(16)}\n")
print(".env dibuat")
