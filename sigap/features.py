"""Lapisan 2 - ekstraksi fitur streaming.

Kelas FlowFeaturizer dipakai sama persis saat pelatihan (replay) dan saat
inferensi langsung, sehingga tidak ada perbedaan fitur (train/serve skew).
Alamat IP, port mentah, waktu absolut, dan user-agent sengaja TIDAK dijadikan
fitur supaya model tidak menghafal identitas penyerang.
"""
from __future__ import annotations
import math, re
from collections import Counter, OrderedDict, deque
from datetime import datetime
from urllib.parse import unquote_plus

SQL_RE = re.compile(r"\b(union|select|insert|update|delete|drop|sleep|benchmark|concat|information_schema|"
                    r"order\s+by|or\s+\d+\s*=\s*\d+|and\s+\d+\s*=\s*\d+)\b|'\s*(or|and)\b|--\s|;--|0x[0-9a-f]{4,}", re.I)
XSS_RE = re.compile(r"<\s*script|javascript:|on(error|load|click|mouseover)\s*=|alert\s*\(|document\.|<\s*(img|svg|iframe)", re.I)
SPECIAL = set("'\"<>;()=*%|&#")

FLOW_F = ["dur", "pkts_s", "pkts_c", "bytes_s", "bytes_c", "bpp_s", "bpp_c", "byte_ratio",
          "syn", "ack", "rst", "fin", "psh", "is_tcp", "is_udp", "app_http", "app_ssh", "app_tls",
          "app_dns", "app_none", "failed"]
HTTP_F = ["http_n", "url_len_max", "url_special_max", "url_entropy_max", "sql_tokens", "xss_tokens",
          "http_4xx", "http_5xx", "http_post", "url_distinct"]
WIN_F = ["w10_flows", "w60_flows", "w60_ports", "w60_hosts", "w60_failed_ratio", "w60_same_svc",
         "w60_http", "w60_bytes_mean", "w60_iat", "w300_flows", "w300_ports", "w300_same_svc", "w300_failed_ratio"]
FEATURES = FLOW_F + HTTP_F + WIN_F


def ts(s: str) -> float:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def decode_url(u: str) -> str:
    """Normalisasi: decode berulang dan buang komentar SQL agar obfuscation sederhana tidak lolos."""
    for _ in range(3):
        v = unquote_plus(u)
        if v == u:
            break
        u = v
    return re.sub(r"/\*.*?\*/", " ", u)


class _Win:
    """Jendela geser per IP sumber dengan pencacah inkremental (biaya O(1) amortisasi)."""
    __slots__ = ("span", "q", "ports", "hosts", "svc", "failed", "http", "bytes")

    def __init__(self, span):
        self.span, self.q = span, deque()
        self.ports, self.hosts, self.svc = Counter(), Counter(), Counter()
        self.failed = self.http = self.bytes = 0

    def add(self, t, port, host, failed, http, nbytes):
        self.q.append((t, port, host, failed, http, nbytes))
        self.ports[port] += 1; self.hosts[host] += 1; self.svc[(host, port)] += 1
        self.failed += failed; self.http += http; self.bytes += nbytes
        while self.q and self.q[0][0] < t - self.span:
            _, p, h, f, w, b = self.q.popleft()
            for c, k in ((self.ports, p), (self.hosts, h), (self.svc, (h, p))):
                c[k] -= 1
                if c[k] <= 0:
                    del c[k]
            self.failed -= f; self.http -= w; self.bytes -= b


class FlowFeaturizer:
    MAX_HTTP, MAX_SRC, MAX_URLS = 50_000, 50_000, 200

    def __init__(self):
        self.http: OrderedDict = OrderedDict()
        self.src: OrderedDict = OrderedDict()

    # -- peristiwa HTTP diagregasi per flow_id sampai alurnya selesai
    def on_http(self, e: dict) -> None:
        h = e.get("http") or {}
        a = self.http.get(e["flow_id"])
        if a is None:
            a = self.http[e["flow_id"]] = dict(n=0, len=0, sp=0, ent=0.0, sql=0, xss=0, e4=0, e5=0, post=0, urls=set())
            if len(self.http) > self.MAX_HTTP:
                self.http.popitem(last=False)
        a["n"] += 1
        raw = h.get("url") or ""
        if raw and raw not in a["urls"] and len(a["urls"]) < self.MAX_URLS:
            a["urls"].add(raw)
            u = decode_url(raw[:4096]); q = u.split("?", 1)[1] if "?" in u else ""
            a["len"] = max(a["len"], len(u)); a["ent"] = max(a["ent"], _entropy(u))
            a["sp"] = max(a["sp"], sum(ch in SPECIAL for ch in q))
            a["sql"] = max(a["sql"], len(SQL_RE.findall(q))); a["xss"] = max(a["xss"], len(XSS_RE.findall(q)))
        st = int(h.get("status") or 0)
        a["e4"] += 400 <= st < 500; a["e5"] += st >= 500
        a["post"] += h.get("http_method") == "POST"

    def on_flow(self, e: dict) -> tuple[dict, dict]:
        """Kembalikan (metadata, fitur) untuk satu alur yang selesai."""
        f, tcp = e["flow"], e.get("tcp") or {}
        t0, t1 = ts(f["start"]), ts(f["end"])
        ps, pc, bs, bc = f["pkts_toserver"], f["pkts_toclient"], f["bytes_toserver"], f["bytes_toclient"]
        app = e.get("app_proto") or "none"
        proto = e.get("proto", "")
        failed = int(proto == "TCP" and (pc == 0 or (bool(tcp.get("rst")) and ps + pc <= 4)))
        h = self.http.pop(e["flow_id"], None)
        port, host, src = e.get("dest_port", 0), e["dest_ip"], e["src_ip"]

        w = self.src.get(src)
        if w is None:
            w = self.src[src] = (_Win(10), _Win(60), _Win(300))
            if len(self.src) > self.MAX_SRC:
                self.src.popitem(last=False)
        else:
            self.src.move_to_end(src)
        for x in w:
            x.add(t1, port, host, failed, h["n"] if h else 0, bs + bc)
        w10, w60, w300 = w
        n60, n300 = len(w60.q), len(w300.q)
        x = {
            "dur": max(0.0, t1 - t0), "pkts_s": ps, "pkts_c": pc, "bytes_s": bs, "bytes_c": bc,
            "bpp_s": bs / max(ps, 1), "bpp_c": bc / max(pc, 1), "byte_ratio": bs / (bs + bc + 1),
            "syn": int(bool(tcp.get("syn"))), "ack": int(bool(tcp.get("ack"))), "rst": int(bool(tcp.get("rst"))),
            "fin": int(bool(tcp.get("fin"))), "psh": int(bool(tcp.get("psh"))),
            "is_tcp": int(proto == "TCP"), "is_udp": int(proto == "UDP"),
            "app_http": int(app == "http"), "app_ssh": int(app == "ssh"), "app_tls": int(app == "tls"),
            "app_dns": int(app == "dns"), "app_none": int(app in ("none", "failed")), "failed": failed,
            "http_n": h["n"] if h else 0, "url_len_max": h["len"] if h else 0,
            "url_special_max": h["sp"] if h else 0, "url_entropy_max": h["ent"] if h else 0.0,
            "sql_tokens": h["sql"] if h else 0, "xss_tokens": h["xss"] if h else 0,
            "http_4xx": h["e4"] if h else 0, "http_5xx": h["e5"] if h else 0,
            "http_post": h["post"] if h else 0, "url_distinct": len(h["urls"]) if h else 0,
            "w10_flows": len(w10.q), "w60_flows": n60, "w60_ports": len(w60.ports), "w60_hosts": len(w60.hosts),
            "w60_failed_ratio": w60.failed / n60, "w60_same_svc": w60.svc[(host, port)], "w60_http": w60.http,
            "w60_bytes_mean": w60.bytes / n60,
            "w60_iat": (t1 - w60.q[0][0]) / (n60 - 1) if n60 > 1 else 60.0,
            "w300_flows": n300, "w300_ports": len(w300.ports), "w300_same_svc": w300.svc[(host, port)],
            "w300_failed_ratio": w300.failed / n300,
        }
        meta = {"flow_id": e["flow_id"], "ts_start": t0, "ts_end": t1, "src_ip": src, "dest_ip": host,
                "dest_port": port, "proto": proto, "app_proto": app}
        return meta, x
