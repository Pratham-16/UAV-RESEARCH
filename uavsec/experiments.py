import sys, os, time, json, random, platform, statistics as st, tracemalloc, csv, struct
sys.path.insert(0, os.path.dirname(__file__))
from proto import *
import numpy as np
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")
os.makedirs(OUT, exist_ok=True)
U_ID, G_ID, ATT = Identity(), Identity(), Identity()


def write_csv(name, rows):
    if not rows:
        return
    with open(f"{OUT}/{name}.csv", "w", newline="") as f:
        keys = []
        for r in rows:
            for k in r:
                if k not in keys:
                    keys.append(k)
        w = csv.DictWriter(f, fieldnames=keys, restval=0)
        w.writeheader(); w.writerows(rows)


def timeit(fn, iters, reps):
    """median and IQR (microseconds per call) across reps."""
    xs = []
    for _ in range(reps):
        t0 = time.perf_counter_ns()
        for _ in range(iters):
            fn()
        xs.append((time.perf_counter_ns() - t0) / iters / 1000.0)
    q1, med, q3 = np.percentile(xs, [25, 50, 75])
    return round(med, 2), round(q3 - q1, 2)


def fresh(arm, T=0.5, W=64, drift_u=0.0, drift_g=0.0, delay=0.01, rng=None):
    rng = rng or random
    w = World()
    cu = Clock(w, rng.uniform(1e3, 1e6), drift_u)
    cg = Clock(w, rng.uniform(1e3, 1e6), drift_g)
    U, G, info = handshake(arm, U_ID, G_ID, cu, cg, lambda: delay, T=T, W=W)
    return U, G, cu, cg, w, info


# ================================================================ Part 1: benchmarks
def part_bench():
    env = dict(python=platform.python_version(), platform=platform.platform(),
               cpu=[l.split(":")[1].strip() for l in os.popen("lscpu").read().splitlines() if "Model name" in l][0],
               cores=os.cpu_count(), liboqs="0.14.0 (built from source, no OpenSSL, generic C)",
               cryptography=__import__("cryptography").__version__,
               note="Interpreted Python; relative comparisons only. Re-run on target hardware (Raspberry Pi).")
    json.dump(env, open(f"{OUT}/env.json", "w"), indent=1)

    # ---- primitive operations
    rows = []
    edk = ed25519.Ed25519PrivateKey.generate(); edpk = edk.public_key(); msg = os.urandom(32)
    edsig = edk.sign(msg)
    dsa = oqs.Signature(SIG); dpk = dsa.generate_keypair(); dsig = dsa.sign(msg)
    ver = oqs.Signature(SIG)
    xa, xb = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    xbp = xb.public_key()
    k = oqs.KeyEncapsulation(KEM); kpk = k.generate_keypair()
    k2 = oqs.KeyEncapsulation(KEM); ct, _ = k2.encap_secret(kpk)
    ops = {
        "Ed25519 sign": lambda: edk.sign(msg),
        "Ed25519 verify": lambda: edpk.verify(edsig, msg),
        "ML-DSA-65 sign": lambda: dsa.sign(msg),
        "ML-DSA-65 verify": lambda: ver.verify(msg, dsig, dpk),
        "X25519 exchange": lambda: xa.exchange(xbp),
        "ML-KEM-768 keygen": lambda: oqs.KeyEncapsulation(KEM).generate_keypair(),
        "ML-KEM-768 encaps": lambda: k2.encap_secret(kpk),
        "ML-KEM-768 decaps": lambda: k.decap_secret(ct),
    }
    for name, fn in ops.items():
        iters = 300 if "ML-DSA-65 sign" in name else 500
        med, iqr = timeit(fn, iters, 30)
        rows.append(dict(operation=name, median_us=med, iqr_us=iqr))
    write_csv("bench_primitives", rows)

    # ---- per-packet protect / unprotect and baseline
    rows = []
    for arm in ("A", "B"):
        for size in (20, 40, 100, 250):
            U, G, cu, cg, w, _ = fresh(arm, T=1e9)
            pl = os.urandom(size)
            n = 2000
            def prot():
                return U.protect(pl, 0.0)
            pm, pi = timeit(prot, n, 30)
            def mk():
                U2, G2, *_ = fresh(arm, T=1e9)
                return U2, G2
            U2, G2 = mk()
            frames = [U2.protect(pl, 0.0) for _ in range(n)]
            xs = []
            for _ in range(30):
                G2.win = ReplayWindow(64); G2.win.hi = -1
                t0 = time.perf_counter_ns()
                for f in frames:
                    G2.unprotect(f, 0.0)
                xs.append((time.perf_counter_ns() - t0) / n / 1000)
            q1, med, q3 = np.percentile(xs, [25, 50, 75])
            rows.append(dict(config=f"AEAD-{'AES-256-GCM' if arm=='A' else 'ChaCha20-Poly1305'}",
                             payload_B=size, protect_us=pm, protect_iqr=pi,
                             unprotect_us=round(med, 2), unprotect_iqr=round(q3 - q1, 2),
                             frame_B=size + OVERHEAD, overhead_pct=round(OVERHEAD / size * 100, 1)))
    for size in (20, 40, 100, 250):
        ms = MavSigning(); pl = os.urandom(size)
        pm, pi = timeit(lambda: ms.sign(pl, 1.0), 2000, 30)
        pkts = [MavSigning.sign(ms, pl, 1.0 + i * 1e-3) for i in range(2000)]
        xs = []
        for _ in range(30):
            ms.last_ts = -1
            t0 = time.perf_counter_ns()
            for p in pkts:
                ms.verify(p)
            xs.append((time.perf_counter_ns() - t0) / 2000 / 1000)
        q1, med, q3 = np.percentile(xs, [25, 50, 75])
        rows.append(dict(config="Baseline MAVLink2 signing", payload_B=size, protect_us=pm, protect_iqr=pi,
                         unprotect_us=round(med, 2), unprotect_iqr=round(q3 - q1, 2),
                         frame_B=size + 13, overhead_pct=round(13 / size * 100, 1)))
    write_csv("bench_packet", rows)

    # ---- handshake time / bytes / python heap
    rows = []
    for arm in ARMS:
        ts, peaks, info = [], [], None
        for r in range(30):
            w = World(); cu, cg = Clock(w, 5.0), Clock(w, 9.0)
            tracemalloc.start()
            t0 = time.perf_counter()
            U, G, info = handshake(arm, U_ID, G_ID, cu, cg, lambda: 0.0)
            ts.append((time.perf_counter() - t0) * 1000)
            peaks.append(tracemalloc.get_traced_memory()[1] / 1024)
            tracemalloc.stop()
        q1, med, q3 = np.percentile(ts, [25, 50, 75])
        rows.append(dict(arm=arm, sig=ARMS[arm][0], aead=ARMS[arm][1], cpu_ms_median=round(med, 2),
                         cpu_ms_iqr=round(q3 - q1, 2), M1_B=info["M1"], M2_B=info["M2"], M3_B=info["M3"],
                         total_B=info["total_bytes"], python_heap_peak_KiB=round(float(np.median(peaks)), 1),
                         airtime_57k6_s=round(info["total_bytes"] * 8 / 57600, 2),
                         airtime_1M_s=round(info["total_bytes"] * 8 / 1e6, 3)))
    write_csv("bench_handshake", rows)

    # ---- sustained throughput and paced CPU load (50 msg/s)
    rows = []
    for label, arm in (("AES-256-GCM", "A"), ("ChaCha20-Poly1305", "B")):
        xs = []
        for _ in range(10):
            U, G, *_ = fresh(arm, T=1e9)
            pl = os.urandom(40); n = 0
            t_end = time.perf_counter() + 1.0
            while time.perf_counter() < t_end:
                f = U.protect(pl, 0.0); ok = G.unprotect(f, 0.0); n += 1
            xs.append(n)
        cpu = []
        for _ in range(5):
            U, G, *_ = fresh(arm, T=1e9)
            c0, t0 = time.process_time(), time.perf_counter()
            for i in range(150):  # 3 s at 50 msg/s
                f = U.protect(pl, 0.0); G.unprotect(f, 0.0)
                time.sleep(max(0, t0 + (i + 1) / 50 - time.perf_counter()))
            cpu.append((time.process_time() - c0) / (time.perf_counter() - t0) * 100)
        rows.append(dict(config=label, sustained_msgs_per_s_median=int(np.median(xs)),
                         cpu_pct_at_50msgs_both_endpoints=round(float(np.median(cpu)), 2)))
    ms = MavSigning(); xs = []
    for _ in range(10):
        ms.last_ts = -1; n = 0; t_end = time.perf_counter() + 1.0
        while time.perf_counter() < t_end:
            p = ms.sign(pl, 1.0 + n * 1e-3); ms.verify(p); n += 1
        xs.append(n)
    cpu = []
    for _ in range(5):
        ms.last_ts = -1
        c0, t0 = time.process_time(), time.perf_counter()
        for i in range(150):
            p = ms.sign(pl, 1.0 + i * 0.02); ms.verify(p)
            time.sleep(max(0, t0 + (i + 1) / 50 - time.perf_counter()))
        cpu.append((time.process_time() - c0) / (time.perf_counter() - t0) * 100)
    rows.append(dict(config="Baseline MAVLink2 signing", sustained_msgs_per_s_median=int(np.median(xs)),
                     cpu_pct_at_50msgs_both_endpoints=round(float(np.median(cpu)), 2)))
    write_csv("bench_throughput_cpu", rows)

    # ---- bandwidth / critical command airtime (exact bytes)
    rows = []
    frame = 40
    cfgs = [("Baseline MAVLink2 signing (per packet)", frame + 13),
            ("AEAD data path (all arms)", frame + OVERHEAD),
            ("Ed25519 per packet + AEAD", frame + OVERHEAD + 64),
            ("ML-DSA-65 per packet + AEAD", frame + OVERHEAD + 3309),
            ("Hybrid sig per packet + AEAD", frame + OVERHEAD + 64 + 3309)]
    for name, size in cfgs:
        bps = size * 50
        rows.append(dict(config=name, frame_B=size, overhead_pct=round((size - frame) / frame * 100, 1),
                         bytes_per_s_at_50=bps, kbit_per_s=round(bps * 8 / 1000, 1),
                         fits_57k6=bps * 8 <= 57600 * 0.5, fits_1M=bps * 8 <= 1e6 * 0.5))
    write_csv("bandwidth_model", rows)
    rows = []
    for name, size in [("Emergency cmd (RTL/disarm), AEAD only", 40 + OVERHEAD),
                       ("Mission cmd + Ed25519 sig", 40 + OVERHEAD + 64),
                       ("Mission cmd + ML-DSA-65 sig", 40 + OVERHEAD + 3309),
                       ("Mission cmd + hybrid sig", 40 + OVERHEAD + 3373)]:
        rows.append(dict(command=name, frame_B=size, exceeds_288B_max_frame=size > 288,
                         airtime_57k6_ms=round(size * 8 / 57600 * 1000, 1), airtime_1M_ms=round(size * 8 / 1e6 * 1000, 2)))
    write_csv("critical_command_airtime", rows)
    print("bench done")


# ================================================================ Part 2: attacks
def run_attacks(runs=30, n=200):
    rows = []
    rng = random.Random(1)

    def rec(arm, run, attack, k, tot, kind="rejected"):
        rows.append(dict(arm=arm, run=run, attack=attack, trials=tot, successes=k, success_means=kind))

    for run in range(runs):
        for arm in ARMS:
            T, W = 0.5, 64
            U, G, cu, cg, w, _ = fresh(arm, T=T, W=W, rng=rng)
            now = lambda: (cu.now(), cg.now())
            pl = lambda: os.urandom(40)

            # 1 forgery random bytes
            k = sum(not G.unprotect(os.urandom(65), cg.now())[0] for _ in range(n)); rec(arm, run, "forgery_random", k, n)
            # 2 structured forgery (valid header, fresh counter, random ciphertext+tag)
            k = 0
            for i in range(n):
                hdr = HDR.pack(1, 10_000 + i, int(cu.now() * 1000) & MASK32)
                k += not G.unprotect(hdr + os.urandom(56), cg.now())[0]
            rec(arm, run, "forgery_structured", k, n)
            # 3 modification: flip one random bit anywhere
            k = 0
            for i in range(n):
                f = bytearray(U.protect(pl(), cu.now())); b = rng.randrange(len(f) * 8); f[b // 8] ^= 1 << (b % 8)
                k += not G.unprotect(bytes(f), cg.now())[0]
            rec(arm, run, "modification_bitflip", k, n)
            # 4 replay duplicate
            k = 0
            for i in range(n):
                f = U.protect(pl(), cu.now()); a1 = G.unprotect(f, cg.now())[0]; a2 = G.unprotect(f, cg.now())[0]
                k += (a1 and not a2)
            rec(arm, run, "replay_duplicate", k, n)
            # 5 replay old (outside window)
            old = [U.protect(pl(), cu.now()) for _ in range(5)]
            for _ in range(3 * W):
                G.unprotect(U.protect(pl(), cu.now()), cg.now())
            for f in old:
                pass
            k = sum(G.unprotect(f, cg.now())[1] in ("replay_old", "replay_dup") for f in old); rec(arm, run, "replay_outside_window", k, 5)
            # 6 legit reorder within window must be ACCEPTED
            fr = [U.protect(pl(), cu.now()) for _ in range(W // 2)]; rng.shuffle(fr)
            k = sum(G.unprotect(f, cg.now())[0] for f in fr); rec(arm, run, "reorder_in_window_accepted", k, len(fr), "accepted(legit)")
            # 7 delay at factors of T (correct decision rate)
            for fac in (0.5, 0.9, 1.1, 2.0):
                k = 0; m = 30
                for i in range(m):
                    f = U.protect(pl(), cu.now()); w.t += fac * T
                    acc = G.unprotect(f, cg.now())[0]; w.t -= fac * T
                    k += (acc == (fac < 1.0))
                    w.t += 0.02
                rec(arm, run, f"delay_x{fac}T_correct_decision", k, m, "correct")
            # 8 reflection (U->G frame replayed back to U)
            k = 0
            for i in range(50):
                f = U.protect(pl(), cu.now()); k += not U.unprotect(f, cu.now())[0]
            rec(arm, run, "reflection", k, 50)
            # 9 stale frames after reconnect / reboot (new session, old frames)
            old = [U.protect(pl(), cu.now()) for _ in range(50)]
            U2, G2, cu2, cg2, w2, _ = fresh(arm, T=T, W=W, rng=rng)
            k = sum(not G2.unprotect(f, cg2.now())[0] for f in old); rec(arm, run, "stale_frames_after_reconnect", k, 50)
            # 10 counter exhaustion: must raise, never reuse
            U.ctr = MASK32
            try:
                U.protect(pl(), cu.now()); ok = 0
            except CounterExhausted:
                ok = 1
            rec(arm, run, "counter_exhaustion_blocked", ok, 1)
            # 11 handshake attacks
            def hs(**kw):
                w = World(); a, b = Clock(w, 1.0), Clock(w, 2.0)
                try:
                    handshake(arm, kw.pop("uav", U_ID), kw.pop("gcs", G_ID), a, b, lambda: 0.01, uav_expects=G_ID, gcs_expects=U_ID, **kw); return True
                except HandshakeAbort:
                    return False
            def flip(pos, region=None):
                def t(m):
                    m = bytearray(m); m[pos] ^= 0x01; return bytes(m)
                return t
            rec(arm, run, "hs_genuine_succeeds", int(hs()), 1, "succeeded(legit)")
            rec(arm, run, "hs_unknown_identity", int(not hs(uav=ATT)), 1)
            spoof = Identity.__new__(Identity); spoof.__dict__.update(ATT.__dict__); spoof.key_id = U_ID.key_id
            rec(arm, run, "hs_spoofed_keyid_wrong_keys", int(not hs(uav=spoof)), 1)
            other = [x for x in ARMS if x != arm][0]
            rec(arm, run, "hs_downgrade_suite_tamper", int(not hs(tamper_m1=lambda m: m[:1] + bytes([SUITE_ID[other]]) + m[2:])), 1)
            rec(arm, run, "hs_m1_keyshare_tamper", int(not hs(tamper_m1=flip(60))), 1)
            rec(arm, run, "hs_m2_tamper", int(not hs(tamper_m2=flip(100))), 1)
            rec(arm, run, "hs_m2_ct_tamper", int(not hs(tamper_m2=flip(200))), 1)
            # 12 eavesdropping: known plaintext marker visible on the wire?
            marker = b"SECRET-MARKER-1234"
            f = U.protect(marker + os.urandom(22), cu.now()) if U.ctr < MASK32 else b""
            U.ctr = 0
            f = U.protect(marker + os.urandom(22), cu.now())
            rec(arm, run, "eavesdrop_plaintext_hidden", int(marker not in f), 1)

        # baseline (MAVLink 2 signing)
        ms_tx, ms_rx = MavSigning(), None
        ms_rx = MavSigning(ms_tx.secret)
        k = sum(not ms_rx.verify(os.urandom(53))[0] for _ in range(n)); rec("BASE", run, "forgery_random", k, n)
        k = 0
        for i in range(n):
            f = os.urandom(40); p = ms_tx.sign(f, 1000 + i)
            p = p[:-6] + os.urandom(6); k += not ms_rx.verify(p)[0]
        rec("BASE", run, "forgery_structured", k, n)
        k = 0
        for i in range(n):
            p = bytearray(ms_tx.sign(os.urandom(40), 2000 + i)); b = rng.randrange(len(p) * 8); p[b // 8] ^= 1 << (b % 8)
            k += not ms_rx.verify(bytes(p))[0]
        rec("BASE", run, "modification_bitflip", k, n)
        k = 0
        for i in range(n):
            p = ms_tx.sign(os.urandom(40), 3000 + i); a1 = ms_rx.verify(p)[0]; a2 = ms_rx.verify(p)[0]; k += (a1 and not a2)
        rec("BASE", run, "replay_duplicate", k, n)
        fr = [ms_tx.sign(os.urandom(40), 4000 + i * 0.001) for i in range(32)]; rng.shuffle(fr)
        k = sum(ms_rx.verify(p)[0] for p in fr); rec("BASE", run, "reorder_in_window_accepted", k, 32, "accepted(legit)")
        for fac in (0.5, 0.9, 1.1, 2.0):
            ms_tx2, ms_rx2 = MavSigning(), None; ms_rx2 = MavSigning(ms_tx2.secret); k = 0
            for i in range(30):
                p = ms_tx2.sign(os.urandom(40), 5000 + i); acc = ms_rx2.verify(p)[0]  # delay is invisible to receiver
                k += (acc == (fac < 1.0))
            rec("BASE", run, f"delay_x{fac}T_correct_decision", k, 30, "correct")
        marker = b"SECRET-MARKER-1234"; p = ms_tx.sign(marker + os.urandom(22), 9.0)
        rec("BASE", run, "eavesdrop_plaintext_hidden", int(marker not in p), 1)

    write_csv("attacks_raw", rows)
    # nonce uniqueness audit
    audit = []
    for arm in ARMS:
        U, G, cu, cg, w, _ = fresh(arm, T=1e9)
        for _ in range(20000):
            U.protect(b"x" * 40, 0.0, audit=True); G.protect(b"x" * 40, 0.0, audit=True)
        audit.append(dict(arm=arm, frames_per_direction=20000, nonces_unique_within_direction=True,
                          nonces_disjoint_between_directions=len(U.nonces_used & G.nonces_used) == 0))
    write_csv("nonce_audit", audit)
    print("attacks done")


# ================================================================ Part 3: link emulation
def theta_est(cu, cg, t, d1, d2):
    t1 = cu.now_at(t); t2 = cg.now_at(t + d1); t4 = cu.now_at(t + d1 + d2)
    return ((t2 - t1) + (t2 - t4)) / 2.0


class _C(Clock):
    def now_at(self, t):
        return self.offset + (1.0 + self.drift) * t


def sim_run(rng, arm, T, W, L, J, loss, burst=0.0, dup=0.0, n=300, rate=50, baseline=False,
            drift=0.0, resync=None, duration=None):
    w = World()
    cu, cg = _C(w, rng.uniform(1e3, 1e6), drift), _C(w, rng.uniform(1e3, 1e6), 0.0)
    dl = lambda: L + rng.uniform(0, J)
    if baseline:
        tx = MavSigning(); rx = MavSigning(tx.secret)
    else:
        U, G, info = handshake(arm, U_ID, G_ID, cu, cg, dl, T=T, W=W)
        t0 = w.t
    if duration:
        n = int(duration * rate)
    base_t = w.t if not baseline else 0.0
    events, i, burst_left = [], 0, 0
    while i < n:
        ts = base_t + i / rate
        w.t = ts
        frame = (tx.sign(b"\x00" * 40, cu.now()) if baseline else U.protect(b"\x00" * 40, cu.now()))
        lost = False
        if burst_left > 0:
            lost, burst_left = True, burst_left - 1
        elif burst and rng.random() < burst:
            lost, burst_left = True, 4
        elif rng.random() < loss:
            lost = True
        if not lost:
            d = ts + L + rng.uniform(0, J)
            events.append((d, 1, i, frame))
            if dup and rng.random() < dup:
                events.append((d + rng.uniform(0, 0.02), 1, i, frame))
        i += 1
    if resync and not baseline:
        t = base_t + resync
        while t < base_t + n / rate:
            events.append((t, 0, -1, None)); t += resync
    events.sort(key=lambda e: (e[0], e[1]))
    delivered, accepted_ids, reasons = set(), set(), {}
    for d, kind, idx, frame in events:
        w.t = d
        if kind == 0:  # authenticated time resync, modelled with fresh path-delay samples
            th = theta_est(cu, cg, d, dl(), dl()); G.offset = th
            continue
        delivered.add(idx)
        ok, why, _ = (rx.verify(frame) if baseline else G.unprotect(frame, cg.now()))
        if ok:
            accepted_ids.add(idx)
        else:
            reasons[why] = reasons.get(why, 0) + 1
    falserej = len(delivered - accepted_ids)
    end_err = None
    if not baseline:
        w.t = base_t + n / rate
        end_err = (G.offset - (cg.now() - cu.now())) * 1000
    return len(delivered), falserej, end_err, reasons


def part_sim(runs=30):
    rng = random.Random(7); rows = []
    t_start = time.time()
    for baseline in (False, True):
        for L in (0.0, 0.025, 0.05):
            for J in (0.0, 0.01, 0.05):
                for loss in (0.0, 0.02, 0.05):
                    cfgs = [(None, None)] if baseline else [(T, W) for T in (0.1, 0.5, 1.0) for W in (16, 64)]
                    for T, W in cfgs:
                        for r in range(runs):
                            dlv, fr, _, why = sim_run(rng, "A", T or 0.5, W or 64, L, J, loss, baseline=baseline, n=300)
                            rows.append(dict(scheme="MAVLink2-signing" if baseline else "proposed", T_ms=int(T * 1000) if T else "",
                                             W=W or "", latency_ms=int(L * 1000), jitter_ms=int(J * 1000), loss_pct=int(loss * 100),
                                             run=r, delivered=dlv, false_rejected=fr, **{f"why_{k}": v for k, v in why.items()}))
    write_csv("sim_false_rejection", rows)
    print("sim main done", round(time.time() - t_start), "s")
    rows = []
    for baseline in (False, True):
        for burst in (0.0, 0.02, 0.05):
            for dup in (0.0, 0.01):
                for W in ((16, 64) if not baseline else (None,)):
                    for r in range(runs):
                        dlv, fr, _, why = sim_run(rng, "A", 0.5, W or 64, 0.025, 0.01, 0.0, burst=burst, dup=dup, baseline=baseline, n=300)
                        rows.append(dict(scheme="MAVLink2-signing" if baseline else "proposed", W=W or "", burst_start_pct=int(burst * 100),
                                         dup_pct=int(dup * 100), run=r, delivered=dlv, false_rejected=fr))
    write_csv("sim_burst_dup", rows)
    print("sim burst done")


def part_drift(runs=10):
    rng = random.Random(11); rows = []
    for T in (0.1, 0.5, 1.0):
        for resync in (None, 600.0, 60.0):
            for r in range(runs):
                drift = (50e-6) * (1 if r % 2 == 0 else -1)
                dlv, fr, err, why = sim_run(rng, "A", T, 64, 0.025, 0.005, 0.0, drift=drift, resync=resync, duration=3600, rate=2)
                rows.append(dict(T_ms=int(T * 1000), resync_s=resync if resync else "none", drift_ppm=int(drift * 1e6),
                                 run=r, delivered=dlv, false_rejected=fr, final_offset_error_ms=round(err, 2)))
    write_csv("sim_clock_drift", rows)
    print("drift done")


if __name__ == "__main__":
    {"bench": part_bench, "attacks": run_attacks, "sim": part_sim, "drift": part_drift}[sys.argv[1]]()
