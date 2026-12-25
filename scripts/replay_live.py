"""Lapisan 1 (mode replay): putar lini masa ke data/live/eve.json pada kecepatan asli (1x)."""
import fcntl, gzip, json, os, sys, time
from datetime import datetime, timezone
H = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); L = H + "/data/live/eve.json"
iso = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
E = [json.loads(l) for l in gzip.open(H + "/data/replay/timeline.jsonl.gz")]; os.makedirs(H + "/data/live", exist_ok=True)
lock = open(H + "/data/live/.lock", "w")
try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError: sys.exit("Replay lain masih berjalan; hentikan dulu agar data tidak tercampur.")
f = open(L, "a"); T0 = time.time() + 1; json.dump({"t0": T0}, open(H + "/data/live/run.json", "w")); i, late = 0, 0
while i < len(E):
    now = time.time() - T0; n = 0
    while i < len(E) and E[i][0] <= now:
        r, o = E[i]; o["timestamp"] = iso(T0 + r)
        if "_rel" in o: a, b = o.pop("_rel"); o["flow"] |= {"start": iso(T0 + a), "end": iso(T0 + b)}
        f.write(json.dumps(o) + "\n"); i += 1; n += 1; late = max(late, now - r)
    if n: f.flush()
    time.sleep(.005)
print(f"{len(E)} peristiwa diputar dalam {time.time() - T0:.0f} detik; keterlambatan maksimum {late * 1000:.0f} ms")
