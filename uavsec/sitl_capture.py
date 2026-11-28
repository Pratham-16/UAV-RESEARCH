"""Capture REAL MAVLink traffic from ArduPilot SITL (UDP) and run it through the protected link.
Usage: python uavsec/sitl_capture.py <udp_port> <seconds>
In MAVProxy (started by sim_vehicle.py) run:  output add 127.0.0.1:<udp_port>
Writes results/sitl_traffic_summary.csv
"""
import socket, sys, os, time, csv
sys.path.insert(0, os.path.dirname(__file__))
from proto import *
import numpy as np

def frames(buf):
    i = 0
    while i < len(buf):
        if buf[i] == 0xFD and i + 12 <= len(buf):
            n = 12 + buf[i + 1] + (13 if buf[i + 2] & 1 else 0)
        elif buf[i] == 0xFE and i + 8 <= len(buf):
            n = 8 + buf[i + 1]
        else:
            i += 1; continue
        if i + n > len(buf): break
        yield bytes(buf[i:i + n]); i += n

port, dur = int(sys.argv[1]), float(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", port)); s.settimeout(1.0)
U_ID, G_ID = Identity(), Identity()
w = World(); cu, cg = Clock(w, 10.0), Clock(w, 20.0)
U, G, _ = handshake("A", U_ID, G_ID, cu, cg, lambda: 0.0, T=1e9)
ms = MavSigning(); sizes, ok, cpu = [], 0, 0.0
t_end = time.time() + dur; t0 = time.time()
while time.time() < t_end:
    try: data, _ = s.recvfrom(4096)
    except socket.timeout: continue
    for f in frames(data):
        c0 = time.perf_counter()
        p = U.protect(f, 0.0); a, why, pl = G.unprotect(p, 0.0)
        cpu += time.perf_counter() - c0
        ok += (a and pl == f); sizes.append(len(f))
el = time.time() - t0; n = len(sizes); sz = np.array(sizes)
if n == 0:
    sys.exit("no MAVLink frames received - check the port and MAVProxy 'output add'")
rows = [dict(frames=n, seconds=round(el, 1), msgs_per_s=round(n / el, 1), median_frame_B=int(np.median(sz)),
             p95_frame_B=int(np.percentile(sz, 95)), max_frame_B=int(sz.max()), roundtrip_ok_pct=round(ok / n * 100, 2),
             raw_kbps=round(sz.sum() * 8 / el / 1000, 2), baseline_signing_kbps=round((sz.sum() + 13 * n) * 8 / el / 1000, 2),
             proposed_aead_kbps=round((sz.sum() + OVERHEAD * n) * 8 / el / 1000, 2),
             overhead_proposed_pct=round(OVERHEAD * n / sz.sum() * 100, 1), overhead_baseline_pct=round(13 * n / sz.sum() * 100, 1),
             crypto_cpu_us_per_frame=round(cpu / n * 1e6, 2))]
os.makedirs("results", exist_ok=True)
with open("results/sitl_traffic_summary.csv", "w", newline="") as fh:
    wr = csv.DictWriter(fh, fieldnames=rows[0].keys()); wr.writeheader(); wr.writerows(rows)
print(rows[0])
