"""Uji evasion slow-rate pada DATA: jarangkan alur serangan yang sudah terekam lalu hitung ulang fitur jendela."""
import numpy as np, pandas as pd
from .features import _Win, WIN_F

def thin(df: pd.DataFrame, gap: float, seed=0) -> pd.DataFrame:
    """Sisakan alur berjarak >= gap detik (dengan jitter +-30 %) per kampanye (hari, skenario, sumber)."""
    rng, out = np.random.default_rng(seed), []
    for _, g in df.sort_values("ts_end").groupby(["day", "scenario", "src_ip"], sort=False):
        keep, nxt = [], -1.0
        for i, t in enumerate(g.ts_end.values):
            if t >= nxt: keep.append(i); nxt = t + gap * rng.uniform(.7, 1.3)
        out.append(_windows(g.iloc[keep].copy()))
    return pd.concat(out, ignore_index=True)

def _windows(g):
    ws, rows = (_Win(10), _Win(60), _Win(300)), []
    for t, p, h, f, w, b in zip(g.ts_end, g.dest_port, g.dest_ip, g.failed, g.http_n, g.bytes_s + g.bytes_c):
        for x in ws: x.add(t, p, h, f, w, b)
        a, m, l = ws; n, k = len(m.q), len(l.q)
        rows.append((len(a.q), n, len(m.ports), len(m.hosts), m.failed / n, m.svc[(h, p)], m.http, m.bytes / n,
                     (t - m.q[0][0]) / (n - 1) if n > 1 else 60.0, k, len(l.ports), l.svc[(h, p)], l.failed / k))
    g[WIN_F] = np.array(rows, dtype="float32"); return g
