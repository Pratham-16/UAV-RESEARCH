# UAV-GCS secure link: research prototype and measured results

Research prototype only (not flight software). Python 3.12, `cryptography`, liboqs 0.14 (ML-KEM-768, ML-DSA-65).

## Layout
- `uavsec/proto.py`: hybrid handshake (X25519 + ML-KEM-768; Ed25519 / ML-DSA-65 / both), AEAD session (AES-256-GCM or ChaCha20-Poly1305), replay window, authenticated-timestamp stale check, MAVLink 2 signing baseline model.
- `uavsec/experiments.py`: `bench`, `attacks`, `sim`, `drift` experiments. Run: `python uavsec/experiments.py <name>`.
- `results/`: raw CSVs, summaries, figures, `env.json` (machine used).

## Design changes vs. design document v2.0
1. Delay detection = authenticated sender timestamp (in AAD) + NTP-style offset from the handshake, refreshed periodically. A receiver-only timer cannot detect delay.
2. Identities pre-provisioned: handshake carries 8-byte key IDs, not public keys.
3. Per-packet overhead is 25 B (sid 1 + counter 4 + timestamp 4 + tag 16).
4. Signatures only on the handshake and on non-urgent mission commands; emergency commands rely on the AEAD only.
5. Arm F (hybrid + ChaCha20-Poly1305) added so signature and AEAD are fully crossed.

## Caveats (must appear in the paper)
- Timings are from interpreted Python on one x86 Xeon core, not a drone-class CPU. Use relative comparisons only; re-run on a Raspberry Pi.
- The link is an emulated model (uniform jitter, iid + burst loss, duplication), not real radio or ArduPilot SITL traffic.
- The MAVLink 2 baseline is my re-implementation of the signing format and its monotonic-timestamp rule. Verify it against the spec and ArduPilot source before citing results.
- 100% attack-rejection results validate the implementation; they are not a security proof. A custom handshake still needs Tamarin/ProVerif analysis.
- Offset estimation assumes roughly symmetric path delay; an attacker who delays one handshake direction biases the offset by up to half the added delay.
