"""Prototype of the UAV-GCS secure link (research prototype, NOT for flight use).

Design changes vs. design document v2.0 (all justified in the report):
  * Delay detection uses an authenticated sender timestamp (4 B, inside AAD) plus a
    clock offset estimated during the handshake (NTP-style, 4 timestamps) and refreshed
    periodically. A receiver-only timer cannot detect delay.
  * Identities are pre-provisioned (assumption A1): handshake carries 8-byte key IDs,
    not full public keys.
  * Per-packet overhead = 1 (sid) + 4 (ctr) + 4 (ts) + 16 (tag) = 25 B.
  * Arm F (hybrid signature + ChaCha20-Poly1305) added so AEAD and signature factors are crossed.
"""
import os, struct, hmac, hashlib
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives import hashes
import oqs

KEM = "ML-KEM-768"
SIG = "ML-DSA-65"
OVERHEAD = 25                      # per-packet bytes added by the security layer
HDR = struct.Struct(">BII")        # sid, counter, ts_ms
MASK32 = 0xFFFFFFFF

ARMS = {  # name: (signature scheme, aead)
    "A": ("ed", "aes"), "B": ("ed", "chacha"),
    "C": ("pq", "aes"), "D": ("pq", "chacha"),
    "E": ("hyb", "aes"), "F": ("hyb", "chacha"),
}
SUITE_ID = {k: i + 1 for i, k in enumerate(ARMS)}
SUITE_NAME = {v: k for k, v in SUITE_ID.items()}


def H(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, n):
    return HKDFExpand(hashes.SHA256(), n, info).derive(prk)


def make_aead(name, key):
    return AESGCM(key) if name == "aes" else ChaCha20Poly1305(key)


# ---------------------------------------------------------------- identities
class Identity:
    """Long-term identity (Ed25519 + ML-DSA-65), generated once, provisioned out of band."""

    def __init__(self):
        self.ed_sk = ed25519.Ed25519PrivateKey.generate()
        self.ed_pk = self.ed_sk.public_key().public_bytes_raw()
        self._dsa = oqs.Signature(SIG)
        self.dsa_pk = self._dsa.generate_keypair()
        self.key_id = H(self.ed_pk, self.dsa_pk)[:8]

    def sign(self, scheme, msg):
        out = b""
        if scheme in ("ed", "hyb"):
            out += self.ed_sk.sign(msg)
        if scheme in ("pq", "hyb"):
            out += self._dsa.sign(msg)
        return out


def verify_sig(scheme, peer_ed_pk, peer_dsa_pk, msg, sig):
    """Hybrid = both must verify (AND)."""
    try:
        off = 0
        if scheme in ("ed", "hyb"):
            ed25519.Ed25519PublicKey.from_public_bytes(peer_ed_pk).verify(sig[:64], msg)
            off = 64
        if scheme in ("pq", "hyb"):
            with oqs.Signature(SIG) as v:
                if not v.verify(msg, sig[off:], peer_dsa_pk):
                    return False
        return True
    except Exception:
        return False


def sig_len(scheme):
    return {"ed": 64, "pq": 3309, "hyb": 64 + 3309}[scheme]


# ---------------------------------------------------------------- replay window
class ReplayWindow:
    def __init__(self, W):
        self.W, self.hi, self.bits = W, -1, 0
        self.mask = (1 << W) - 1

    def check(self, ctr):
        if ctr > self.hi:
            return "ok"
        d = self.hi - ctr
        if d >= self.W:
            return "replay_old"
        return "replay_dup" if (self.bits >> d) & 1 else "ok"

    def update(self, ctr):
        if ctr > self.hi:
            self.bits = ((self.bits << (ctr - self.hi)) | 1) & self.mask
            self.hi = ctr
        else:
            self.bits |= 1 << (self.hi - ctr)


class CounterExhausted(Exception):
    pass


# ---------------------------------------------------------------- session
class Session:
    """One direction pair of protected state. role 'U' sends dir 0, 'G' sends dir 1."""

    def __init__(self, role, k_send, k_recv, salt, aead, offset, T=0.5, W=64, sid=1):
        self.role, self.aead_name = role, aead
        self.send_dir = 0 if role == "U" else 1
        self.s, self.r = make_aead(aead, k_send), make_aead(aead, k_recv)
        self.salt, self.offset, self.T, self.W, self.sid = salt, offset, T, W, sid
        self.ctr = 0
        self.win = ReplayWindow(W)
        self.nonces_used = set()  # audit only (nonce-uniqueness check)

    def _nonce(self, direction, ctr):
        return self.salt + struct.pack(">I", direction) + struct.pack(">I", ctr)

    def protect(self, plain, now, audit=False):
        if self.ctr >= MASK32:
            raise CounterExhausted()
        c, self.ctr = self.ctr, self.ctr + 1
        hdr = HDR.pack(self.sid, c, int(now * 1000) & MASK32)
        n = self._nonce(self.send_dir, c)
        if audit:
            assert n not in self.nonces_used
            self.nonces_used.add(n)
        return hdr + self.s.encrypt(n, plain, hdr)

    def unprotect(self, frame, now):
        """returns (accepted, reason, plaintext). now = receiver local monotonic seconds."""
        if len(frame) < OVERHEAD:
            return False, "len", None
        hdr = frame[:9]
        sid, c, ts = HDR.unpack(hdr)
        if sid != self.sid:
            return False, "sid", None
        st = self.win.check(c)
        if st != "ok":
            return False, st, None
        try:
            plain = self.r.decrypt(self._nonce(1 - self.send_dir, c), frame[9:], hdr)
        except Exception:
            return False, "aead", None
        self.win.update(c)  # authenticated -> counter consumed even if frame is stale
        # age = local receive time - (sender timestamp mapped to local clock); wrap-safe
        d_ms = ((int(now * 1000) - ts - int(self.offset * 1000) + (1 << 31)) & MASK32) - (1 << 31)
        if d_ms > self.T * 1000:
            return False, "stale", None
        if d_ms < -self.T * 1000:
            return False, "future", None
        return True, "ok", plain


# ---------------------------------------------------------------- handshake
def _derive(ss_c, ss_pq, th1):
    prk = hkdf_extract(th1, ss_c + ss_pq)
    return dict(
        u2g=hkdf_expand(prk, b"enc-U2G" + th1, 32),
        g2u=hkdf_expand(prk, b"enc-G2U" + th1, 32),
        fin=hkdf_expand(prk, b"finished" + th1, 32),
        salt=hkdf_expand(prk, b"nonce-salt" + th1, 4),
    )


def _fin_nonce(tag):
    return b"\x00" * 4 + tag * 8  # 12 bytes, used once per key under distinct labels


class HandshakeAbort(Exception):
    pass


class World:
    """Virtual global time + per-endpoint drifting clocks (used by simulation and handshake)."""
    def __init__(self):
        self.t = 0.0


class Clock:
    def __init__(self, world, offset=0.0, drift=0.0):
        self.w, self.offset, self.drift = world, offset, drift

    def now(self):
        return self.offset + (1.0 + self.drift) * self.w.t


def handshake(arm, uav_id, gcs_id, uav_clock, gcs_clock, link_delay, T=0.5, W=64,
              tamper_m1=None, tamper_m2=None, uav_expects=None, gcs_expects=None):
    """Run the 3-message authenticated hybrid handshake in-process.

    uav_id/gcs_id: the identities that actually sign. uav_expects/gcs_expects: the identity each
    side has provisioned for its peer (default: genuine peer). tamper_* model an active attacker.
    Returns (uav_session, gcs_session, info). Raises HandshakeAbort on any verification failure.
    """
    world = uav_clock.w
    sig_scheme, aead = ARMS[arm]
    uav_expects = uav_expects or gcs_id
    gcs_expects = gcs_expects or uav_id
    info = {}

    # ---- M1: U -> G
    x_u = x25519.X25519PrivateKey.generate()
    kem = oqs.KeyEncapsulation(KEM)
    kem_pk = kem.generate_keypair()
    t1 = uav_clock.now()
    m1_u = (bytes([1, SUITE_ID[arm]]) + uav_id.key_id + os.urandom(32) + struct.pack(">d", t1)
            + x_u.public_key().public_bytes_raw() + kem_pk)
    m1_g = tamper_m1(m1_u) if tamper_m1 else m1_u          # what G actually receives
    info["M1"] = len(m1_u)
    world.t += link_delay()

    # ---- G processes M1, sends M2
    if m1_g[2:10] != gcs_expects.key_id:
        raise HandshakeAbort("unknown initiator identity")
    suite_g = SUITE_NAME[m1_g[1]]
    scheme_g, aead_g = ARMS[suite_g]
    t2 = gcs_clock.now()
    x_g = x25519.X25519PrivateKey.generate()
    ss_c_g = x_g.exchange(x25519.X25519PublicKey.from_public_bytes(m1_g[50:82]))
    with oqs.KeyEncapsulation(KEM) as kg:
        ct, ss_pq_g = kg.encap_secret(m1_g[82:])
    t3 = gcs_clock.now()
    m2_core = (gcs_id.key_id + os.urandom(32) + struct.pack(">dd", t2, t3)
               + x_g.public_key().public_bytes_raw() + ct)
    th1_g = H(m1_g, m2_core)
    kg_ = _derive(ss_c_g, ss_pq_g, th1_g)
    sig_g = gcs_id.sign(scheme_g, th1_g)
    fin_g = make_aead(aead_g, kg_["g2u"]).encrypt(
        _fin_nonce(b"G"), hmac.new(kg_["fin"], b"G" + th1_g, hashlib.sha256).digest(), th1_g)
    m2_g = m2_core + sig_g + fin_g
    m2_u = tamper_m2(m2_g) if tamper_m2 else m2_g          # what U actually receives
    info["M2"] = len(m2_g)
    world.t += link_delay()

    # ---- U processes M2 (verifies against its OWN M1 -> downgrade/tamper detection)
    t4 = uav_clock.now()
    core_len = len(m2_core)
    core_u, rest = m2_u[:core_len], m2_u[core_len:]
    sl = sig_len(sig_scheme)
    sig_g_u, fin_g_u = rest[:sl], rest[sl:]
    if core_u[:8] != uav_expects.key_id:
        raise HandshakeAbort("unknown responder identity")
    th1_u = H(m1_u, core_u)
    if not verify_sig(sig_scheme, uav_expects.ed_pk, uav_expects.dsa_pk, th1_u, sig_g_u):
        raise HandshakeAbort("responder signature invalid")
    ct_u, xpk_g = core_u[core_len - 1088:], core_u[core_len - 1088 - 32:core_len - 1088]
    ss_c_u = x_u.exchange(x25519.X25519PublicKey.from_public_bytes(xpk_g))
    ss_pq_u = kem.decap_secret(ct_u)
    ku = _derive(ss_c_u, ss_pq_u, th1_u)
    try:
        fin_pt = make_aead(aead, ku["g2u"]).decrypt(_fin_nonce(b"G"), fin_g_u, th1_u)
    except Exception:
        raise HandshakeAbort("responder Finished invalid")
    if not hmac.compare_digest(fin_pt, hmac.new(ku["fin"], b"G" + th1_u, hashlib.sha256).digest()):
        raise HandshakeAbort("responder Finished mismatch")

    # ---- M3: U -> G
    th2_u = H(th1_u, sig_g_u, fin_g_u)
    sig_u = uav_id.sign(sig_scheme, th2_u)
    fin_u = make_aead(aead, ku["u2g"]).encrypt(
        _fin_nonce(b"U"),
        hmac.new(ku["fin"], b"U" + th2_u, hashlib.sha256).digest() + struct.pack(">d", t4), th2_u)
    m3 = sig_u + fin_u
    info["M3"] = len(m3)
    world.t += link_delay()

    # ---- G processes M3
    th2_g = H(th1_g, sig_g, fin_g)
    if not verify_sig(scheme_g, gcs_expects.ed_pk, gcs_expects.dsa_pk, th2_g, m3[:sig_len(scheme_g)]):
        raise HandshakeAbort("initiator signature invalid")
    try:
        fp = make_aead(aead_g, kg_["u2g"]).decrypt(_fin_nonce(b"U"), m3[sig_len(scheme_g):], th2_g)
    except Exception:
        raise HandshakeAbort("initiator Finished invalid")
    if not hmac.compare_digest(fp[:32], hmac.new(kg_["fin"], b"U" + th2_g, hashlib.sha256).digest()):
        raise HandshakeAbort("initiator Finished mismatch")
    t4_g = struct.unpack(">d", fp[32:])[0]

    # ---- clock offset (NTP-style): theta = G_time - U_time
    theta_u = ((t2 - t1) + (t3 - t4)) / 2.0
    theta_g = ((t2 - t1) + (t3 - t4_g)) / 2.0
    info["total_bytes"] = info["M1"] + info["M2"] + info["M3"]
    U = Session("U", ku["u2g"], ku["g2u"], ku["salt"], aead, offset=-theta_u, T=T, W=W)
    G = Session("G", kg_["g2u"], kg_["u2g"], kg_["salt"], aead_g, offset=+theta_g, T=T, W=W)
    return U, G, info


def resync_offset(uav_clock, gcs_clock, link_delay):
    """Authenticated 2-way time exchange (modelled): returns (offset_for_U, offset_for_G)."""
    w = uav_clock.w
    t1 = uav_clock.now(); w.t += link_delay()
    t2 = gcs_clock.now(); t3 = gcs_clock.now(); w.t += link_delay()
    t4 = uav_clock.now()
    theta = ((t2 - t1) + (t3 - t4)) / 2.0
    return -theta, +theta


# ---------------------------------------------------------------- MAVLink 2 signing baseline
class MavSigning:
    """Model of MAVLink 2 packet signing: 13 B signature = link_id(1) + timestamp(6, 10 us units)
    + first 6 bytes of SHA-256(secret_key || frame || link_id || timestamp). This is a keyed SHA-256
    construction, NOT HMAC (checked against the reference C code). Receiver rejects a packet whose
    timestamp is <= the last accepted one for the stream (matches mavlink_signature_check). Omitted:
    the new-stream 60 s rule and the NO_TIMESTAMPS flag. No encryption, no delay detection."""
    SIG = 13

    def __init__(self, secret=None):
        self.secret = secret or os.urandom(32)
        self.last_ts = -1

    def sign(self, frame, now):
        ts = int(now * 1e5) & ((1 << 48) - 1)
        body = bytes([0]) + ts.to_bytes(6, "little")
        mac = hashlib.sha256(self.secret + frame + body).digest()[:6]
        return frame + body + mac

    def verify(self, pkt):
        frame, body, mac = pkt[:-13], pkt[-13:-6], pkt[-6:]
        if not hmac.compare_digest(hashlib.sha256(self.secret + frame + body).digest()[:6], mac):
            return False, "sig", None
        ts = int.from_bytes(body[1:], "little")
        if ts <= self.last_ts:
            return False, "replay_ts", None
        self.last_ts = ts
        return True, "ok", frame
