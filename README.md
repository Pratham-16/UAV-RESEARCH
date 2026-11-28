# Hybrid Post-Quantum Authenticated-Encryption Layer for MAVLink UAV-GCS Links

Research prototype and measured results accompanying the paper *"A Hybrid
Post-Quantum Authenticated-Encryption Layer for MAVLink UAV-Ground Control
Links: Design, Freshness Enforcement, and Measured Overhead."*

**Not flight software.** This is a research prototype for evaluation only.

## Contents

- `uavsec/` — the prototype: hybrid handshake (X25519 + ML-KEM-768, Ed25519 /
  ML-DSA-65 / hybrid signatures), AEAD session layer with a replay window and
  authenticated-timestamp staleness check, a model of MAVLink 2 signing, and
  the experiment harness (`experiments.py`) and SITL capture tool
  (`sitl_capture.py`).
- `results/` — raw CSVs, figures, and the environment the benchmarks ran on
  (`env.json`).
- `formal/` — Verifpal models (`models/*.vp`) covering normal operation and
  eight key-compromise scenarios, the generator script (`gen.py`), and raw
  tool output (`out_*.txt`).

## Requirements

Python 3.12+, `cryptography`, `numpy`, `scipy`, `pandas`, `matplotlib`,
`pymavlink`, and [liboqs](https://github.com/open-quantum-safe/liboqs) 0.14.0
built from source (ML-KEM-768, ML-DSA-65) with `liboqs-python`. Verifpal
1.6.7 (https://verifpal.com) for the formal models.

## Running

```
python uavsec/experiments.py attacks   # attack-resistance suite
python uavsec/experiments.py bench     # primitive, packet, handshake benchmarks
python uavsec/experiments.py sim       # link-emulated false-rejection study
python uavsec/experiments.py drift     # clock-drift study
./verifpal verify formal/models/s0_baseline.vp
```

## Known limitations (see the paper's Discussion and Limitations section)

- Timings are from interpreted Python on an x86 server CPU, not UAV-class
  hardware.
- The link emulation is a model, not real radio or live ArduPilot SITL
  streaming at radio-throttled rates.
- The MAVLink 2 signing baseline is a reimplementation of the public
  specification and reference C code, not the ArduPilot/PX4 codebase itself.
- The Verifpal analysis is bounded (two concurrent sessions; one session for
  one scenario) and models the protocol by hand, not extracted from the code.
  It does not cover counters, the replay window, timestamps, or the delay
  check.

## License

MIT License — see `LICENSE`.

## Citation

If you use this artifact, please cite the paper (see `CITATION.cff` or the
paper's camera-ready reference once available).
