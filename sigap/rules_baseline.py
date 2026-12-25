"""Pembanding: IDS ambang batas konvensional (aturan statis, tanpa ML)."""
import numpy as np

def predict(df):
    out = np.full(len(df), "benign", dtype=object)
    out[(df.w60_ports > 20).values] = "portscan"
    out[((df.w60_same_svc > 100) & (df.app_http == 1)).values] = "dos"
    out[((df.w60_same_svc > 10) & df.dest_port.isin([21, 22, 23, 3389])).values] = "bruteforce"
    out[((df.sql_tokens >= 2) | (df.xss_tokens >= 1)).values] = "webattack"
    return out
