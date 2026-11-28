"""Generates the Verifpal models of the UAV-GCS handshake: baseline, compromise scenarios, ablations."""
import os
TEMPLATE = r'''// UAV-GCS hybrid post-quantum handshake (research prototype). Scenario: {name}
// {desc}
attacker[active]

principal UAV[
	knows public suite_weak, info, lab_u, lab_g, ad_data
	knows private uav_skc, uav_skq
	uav_pkc = PUBKEY(uav_skc)
	uav_pkq = PUBKEY(uav_skq)
]

principal GCS[
	knows public info, lab_u, lab_g, ad_data
	knows private gcs_skc, gcs_skq
	gcs_pkc = PUBKEY(gcs_skc)
	gcs_pkq = PUBKEY(gcs_skq)
]

// Long-term identities are provisioned out of band (assumption A1): guarded.
UAV -> GCS: [uav_pkc], [uav_pkq]
GCS -> UAV: [gcs_pkc], [gcs_pkq]

principal UAV[
	generates x_u, dk_u, n_u, suite
	gx_u = {DHPUB}(x_u)
	ek_u = PUBKEY(dk_u)
{LEAK_UAV0}]

// M1 (unguarded: the attacker may modify any field, including the suite)
UAV -> GCS: suite, n_u, gx_u, ek_u

principal GCS[
	generates x_g, n_g, r, n_fg, n_dg, m_g
	gx_g = {DHPUB}(x_g)
	ss_k, ct = KEM_ENCAP(ek_u, r)
	ss_dh = DH_KEX(gx_u, x_g)
	th1 = HASH({TH1_G})
	k_ug, k_gu, k_fin = HKDF(th1, CONCAT(ss_dh, ss_k), info)
	sig_gc = SIGN(gcs_skc, th1)
	sig_gq = SIGN(gcs_skq, th1)
	fin_g = AEAD_ENC(k_gu, n_fg, MAC(k_fin, CONCAT(lab_g, th1)), th1)
{LEAK_GCS0}]

// M2
GCS -> UAV: n_g, gx_g, ct, sig_gc, sig_gq, n_fg, fin_g

principal UAV[
	u_th1 = HASH({TH1_U})
	_ = SIGNVERIF(gcs_pkc, u_th1, sig_gc)?
	_ = SIGNVERIF(gcs_pkq, u_th1, sig_gq)?
	u_ss_dh = DH_KEX(gx_g, x_u)
	u_ss_k = KEM_DECAP(dk_u, ct)
	u_kug, u_kgu, u_kfin = HKDF(u_th1, CONCAT(u_ss_dh, u_ss_k), info)
	u_fg = AEAD_DEC(u_kgu, n_fg, fin_g, u_th1)?
	_ = ASSERT(u_fg, MAC(u_kfin, CONCAT(lab_g, u_th1)))?
	u_th2 = HASH(u_th1, sig_gc, sig_gq, fin_g)
	sig_uc = SIGN(uav_skc, u_th2)
	sig_uq = SIGN(uav_skq, u_th2)
	generates n_fu, n_du, m_u
	fin_u = AEAD_ENC(u_kug, n_fu, MAC(u_kfin, CONCAT(lab_u, u_th2)), u_th2)
	e_u = AEAD_ENC(u_kug, n_du, m_u, ad_data)
]

// M3 plus the first application frame
UAV -> GCS: sig_uc, sig_uq, n_fu, fin_u, n_du, e_u

principal GCS[
	g_th2 = HASH(th1, sig_gc, sig_gq, fin_g)
	_ = SIGNVERIF(uav_pkc, g_th2, sig_uc)?
	_ = SIGNVERIF(uav_pkq, g_th2, sig_uq)?
	g_fu = AEAD_DEC(k_ug, n_fu, fin_u, g_th2)?
	_ = ASSERT(g_fu, MAC(k_fin, CONCAT(lab_u, g_th2)))?
	m_u_d = AEAD_DEC(k_ug, n_du, e_u, ad_data)?
	e_g = AEAD_ENC(k_gu, n_dg, m_g, ad_data)
]

GCS -> UAV: n_dg, e_g

principal UAV[
	m_g_d = AEAD_DEC(u_kgu, n_dg, e_g, ad_data)?
]
{PHASE1}
queries[
{QUERIES}
]
'''
STD_Q = ["confidentiality? m_u", "confidentiality? m_g",
         "authentication? GCS -> UAV: sig_gc", "authentication? GCS -> UAV: sig_gq",
         "authentication? UAV -> GCS: sig_uc", "authentication? UAV -> GCS: sig_uq",
         "authentication? UAV -> GCS: e_u", "authentication? GCS -> UAV: e_g",
         "authentication? UAV -> GCS: suite",
         "freshness? sig_gc", "freshness? sig_uc"]
S7_Q = ["confidentiality? m_u", "confidentiality? m_g", "authentication? GCS -> UAV: sig_gq", "authentication? UAV -> GCS: sig_uq", "authentication? UAV -> GCS: e_u", "authentication? GCS -> UAV: e_g", "authentication? UAV -> GCS: suite"]
CONF_Q = ["confidentiality? m_u", "confidentiality? m_g"]
TH_FULL_G = "CONCAT(suite, n_u, gx_u, ek_u), CONCAT(n_g, gx_g, ct), CONCAT(uav_pkc, gcs_pkc)"
TH_FULL_U = TH_FULL_G
TH_NOSUITE_G = "CONCAT(n_u, gx_u, ek_u), CONCAT(n_g, gx_g, ct), CONCAT(uav_pkc, gcs_pkc)"

def build(name, desc, dhpub="PUBKEY", leak_u0="", leak_g0="", phase1="", queries=STD_Q, th_g=TH_FULL_G, th_u=TH_FULL_U):
    return TEMPLATE.format(name=name, desc=desc, DHPUB=dhpub, LEAK_UAV0=leak_u0, LEAK_GCS0=leak_g0,
                           TH1_G=th_g, TH1_U=th_u, PHASE1=phase1, QUERIES="\n".join("\t"+q for q in queries))

S = {}
S["s0_baseline"] = build("S0 baseline", "No compromise; active network attacker.")
S["s1_dh_broken_after"] = build("S1 DH broken after the session (harvest-now-decrypt-later)",
    "Discrete log falls at phase 1; recorded traffic must stay confidential because of the KEM.",
    dhpub="PUBKEY[weak from phase 1]", phase1="phase[1]\n", queries=CONF_Q)
S["s2_dh_broken_always"] = build("S2 DH broken from the start", "The attacker can invert every DH public value, including during the session.",
    dhpub="PUBKEY[weak from phase 0]", queries=STD_Q)
S["s3_kem_key_leaked_after"] = build("S3 KEM decapsulation key leaked after the session", "ML-KEM broken later; DH must still protect recorded traffic.",
    phase1="phase[1]\nprincipal UAV[leaks dk_u]\n", queries=CONF_Q)
S["s4_kem_key_leaked_always"] = build("S4 KEM decapsulation key known to the attacker from the start", "ML-KEM broken during the session; DH must still protect it.",
    leak_u0="\tleaks dk_u\n", queries=STD_Q)
S["s5_both_kex_broken"] = build("S5 SANITY: DH and KEM both broken", "Both key-exchange halves broken; confidentiality must FAIL (checks the model is sensitive).",
    dhpub="PUBKEY[weak from phase 0]", leak_u0="\tleaks dk_u\n", queries=CONF_Q)
S["s6_forward_secrecy_sigkeys"] = build("S6 long-term signing keys leaked after the session", "Forward secrecy with respect to identity keys.",
    phase1="phase[1]\nprincipal UAV[leaks uav_skc, uav_skq]\nprincipal GCS[leaks gcs_skc, gcs_skq]\n", queries=CONF_Q)
S["s7_classical_sig_leaked"] = build("S7 classical signing keys known to the attacker", "Ed25519 broken: the post-quantum signature in the AND must still authenticate.",
    leak_u0="\tleaks uav_skc\n", leak_g0="\tleaks gcs_skc\n", queries=S7_Q)
S["s8_both_sigs_leaked"] = build("S8 SANITY: classical and PQ signing keys leaked", "Both signature keys known; authentication must FAIL.",
    leak_u0="\tleaks uav_skc, uav_skq\n", leak_g0="\tleaks gcs_skc, gcs_skq\n", queries=STD_Q)
os.makedirs("models", exist_ok=True)
for k, v in S.items():
    p = f"models/{k}.vp"
    if not os.path.exists(p) or open(p).read() != v:
        open(p, "w").write(v)
print(len(S), "models written")
