"""Keputusan respons bertingkat. Fungsi murni agar mudah diuji dan diaudit."""
import ipaddress

def risk_score(p, max_score, alerts, dests):
    r, a = p["risk"], p["asset_criticality"]
    crit = max([a.get(d, a["default"]) for d in dests] or [a["default"]])
    return round(100 * (r["w_score"] * max_score + r["w_volume"] * min(1, alerts / r["volume_ref"]) + r["w_asset"] * crit), 1)

def whitelisted(p, ip):
    a = ipaddress.ip_address(ip)
    return any(a.version == n.version and a in n for n in map(ipaddress.ip_network, p["whitelist"]))

def decide(p, ip, risk, alerts, recent_auto_blocks=0):
    """-> (tingkat, alasan); tingkat: LOG | ESCALATE | BLOCK"""
    if risk < p["tiers"]["escalate"]: return "LOG", f"risiko {risk} di bawah batas eskalasi"
    if whitelisted(p, ip): return "ESCALATE", "sumber ada di whitelist: blokir otomatis dilarang"
    if risk < p["tiers"]["block"]: return "ESCALATE", f"risiko {risk} butuh keputusan analis"
    if alerts < p["guards"]["min_alerts_to_block"]: return "ESCALATE", f"bukti baru {alerts} alert"
    if recent_auto_blocks >= p["guards"]["max_auto_blocks_per_min"]: return "ESCALATE", "pemutus arus: terlalu banyak blokir otomatis"
    return "BLOCK", f"risiko {risk} dengan {alerts} alert"
