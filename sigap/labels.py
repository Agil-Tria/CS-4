"""Label kebenaran (ground truth) CSE-CIC-IDS2018.

Sumber: tabel jadwal serangan di halaman resmi UNB/CIC
(https://www.unb.ca/cic/datasets/ids-2018.html); IP dan jamnya dicocokkan ulang
dengan PCAP (jam lokal tabel + 4 jam = UTC). Label port scan memakai perilaku:
host yang terinfeksi (skenario Infiltration) menuju subnet internal 172.31.69.0/24.
"""
ATTACKERS = {  # (tanggal, IP sumber): (kelas, skenario)
    ("2018-02-14", "18.221.219.4"): ("bruteforce", "FTP-BruteForce"),
    ("2018-02-14", "13.58.98.64"): ("bruteforce", "SSH-Bruteforce"),
    ("2018-02-15", "18.219.211.138"): ("dos", "DoS-GoldenEye"),
    ("2018-02-15", "18.217.165.70"): ("dos", "DoS-Slowloris"),
    ("2018-02-16", "13.59.126.31"): ("dos", "DoS-SlowHTTPTest"),
    ("2018-02-16", "18.219.193.20"): ("dos", "DoS-Hulk"),
    ("2018-02-22", "18.218.115.60"): ("webattack", "Web-22Feb"),
    ("2018-02-23", "18.218.115.60"): ("webattack", "Web-23Feb"),
}
INFECTED = {("2018-02-28", "172.31.69.24"): "PortScan-28Feb", ("2018-03-01", "172.31.69.13"): "PortScan-1Mar"}


def label(day: str, src: str, dst: str) -> tuple[str, str]:
    """Kembalikan (kelas, skenario). 'background' = asal eksternal tak berlabel, tidak dihitung di metrik utama."""
    if (day, src) in ATTACKERS:
        return ATTACKERS[(day, src)]
    if (day, dst) in ATTACKERS:
        return "exclude", "balasan-ke-penyerang"
    if (day, src) in INFECTED:
        return ("portscan", INFECTED[(day, src)]) if dst.startswith("172.31.69.") else ("exclude", "host-terinfeksi")
    if src.startswith(("172.31.", "fe80", "169.254.")) or src in ("0.0.0.0", "::"):
        return "benign", "benign"
    return "background", "background-eksternal"
