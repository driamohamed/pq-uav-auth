# pq-uav-auth

Python reference implementation of the hybrid post-quantum authentication framework between a ground station (GS) and a mini-drone (UAV) described in the article, together with its data protection layer:

- hybrid key agreement **ML-KEM-512 (Kyber-512) + ECDH P-256**;
- core protocol (Kyber-ECDH) and three signed variants: **ML-DSA-44 (Dilithium-2)**, **ECDSA P-256 (secp256r1)** and **Ed25519**;
- session key derivation `K_ses = KDF({S}_x || N_GS || N_UAV || K)`;
- GPS/IMU telemetry protected with **AES-GCM**, **AES-CBC** or **chaotic XOR**;
- video encrypted with the **Arnold transform + XOR** using a single-use chaotic keystream (Lorenz or unified Lorenz–Lü–Chen system);
- renewal of the UAV's Kyber key pair every N sessions (forward secrecy).

This is a research prototype; it has not undergone an independent security audit.

## Contents

```
pq_uav_auth/
  primitives.py   ML-KEM-512, ML-DSA-44 (liboqs), ECDSA P-256, Ed25519, ECDH, AES-GCM/CBC, HKDF
  keys.py         phase 0: generation and storage of long-term keys
  protocol.py     messages 1 and 2, checks, derivation of K_ses
  chaos.py        Lorenz and unified (Lorenz–Lü–Chen) generators
  arnold.py       Arnold transform
  media.py        session subkeys, frame and telemetry encryption, AES-GCM channel
  session.py      post-authentication exchanges, Kyber key renewal
  transport.py    length-prefixed TCP; serial link (XBee in transparent mode)
  provision.py    tool: generate the keys (phase 0)
  gs.py           tool: ground station
  uav.py          tool: drone
  bench.py        tool: timing measurements
tests/            automated tests (pytest)
examples/         example configuration files
```

## Installation

Python 3.11 or later (tested with 3.11 and 3.13). On each machine:

```bash
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
pip install -r requirements-optional.txt   # OpenCV, pyserial, pytest (optional)
```

**liboqs.** The `liboqs-python` package needs the liboqs C library. If it cannot find it, it downloads and builds it on first import (this takes a few minutes). This requires:

- Linux / Raspberry Pi OS: `sudo apt install git cmake ninja-build build-essential libssl-dev`;
- Windows: Git, CMake and the "Build Tools for Visual Studio" (C compiler).

You can also build liboqs yourself (same version as `liboqs-python`) and point the `OQS_INSTALL_PATH` environment variable to it. Check the installation with:

```bash
python -c "import oqs; print(oqs.oqs_version())"
```

**Raspberry Pi camera.** `picamera2` is installed with apt (`sudo apt install python3-picamera2`). To use it from a virtual environment, create the environment with `python -m venv --system-site-packages venv`.

## Usage

### 1. Phase 0: generate the keys

On a trusted machine:

```bash
python -m pq_uav_auth.provision --out-dir keys
```

This creates `keys/gs_keys.json` (for the GS) and `keys/uav_keys.json` (for the UAV). Each file contains the entity's private keys and the other entity's public keys, for all three signature schemes. Copy `uav_keys.json` to the drone over a secure channel (USB drive, cable), never over the network. Private keys are stored unencrypted: protect these files and never publish them (they are excluded by `.gitignore`).

### 2. Start the ground station, then the drone (Wi-Fi, TCP)

On the GS (it listens):

```bash
python -m pq_uav_auth.gs --keys keys/gs_keys.json --variant ed25519 --host 0.0.0.0 --port 5000 --save-dir frames
```

On the UAV (it connects to the GS):

```bash
python -m pq_uav_auth.uav --keys keys/uav_keys.json --variant ed25519 --host <GS_IP_ADDRESS> --port 5000 \
    --telemetry 5 --telemetry-mode aes-gcm --frames 30 --video-source synthetic --renew-every 1
```

Both sides must use the same variant. Main options:

| Option | Purpose |
|---|---|
| `--variant core / dilithium / ecdsa / ed25519` | core protocol or variants 1, 2, 3 |
| `--host`, `--port`, `--tcp-mode listen/connect` | network (no default address) |
| `--transport serial --serial-device <port> --baudrate 115200` | serial link (XBee module in transparent mode) |
| `--window 5` | freshness window ΔT in seconds (clocks synchronized by NTP or GPS) |
| `--video-source synthetic / picamera2 / camera:0 / file.mp4` | UAV video source |
| `--frame-size 300` | N × N frames (the Arnold transform requires a square image) |
| `--video-system unified / lorenz`, `--telemetry-system lorenz / unified` | chaotic generator for each stream |
| `--telemetry-mode aes-gcm / aes-cbc / chaos` | protection of GPS/IMU packets |
| `--renew-every N` | renew the UAV's Kyber key pair every N sessions (1 = PFS, 0 = never) |
| `--show`, `--save-dir` (GS) | display or save the decrypted video |

All options can be placed in a JSON file: `--config examples/gs.example.json` (command-line values take precedence). See the `examples/` folder.

### 3. Tests

```bash
pip install pytest
python -m pytest -q
```

The tests check in particular:

- a complete GS ↔ UAV handshake, in memory and over local TCP, for all four variants: both sides obtain the same `K_ses`;
- the message sizes: 892 and 140 bytes (ECDSA, Ed25519), 3248 and 2496 bytes (Dilithium), as in the article's field-size table;
- rejection of a modified message, a modified or stale timestamp, a replayed message, a wrong signature key and a variant mismatch;
- encryption/decryption round trips for video frames and telemetry (all three modes), rejection of a replayed frame and skipping of a lost frame;
- Kyber key renewal, followed by a new session that succeeds;
- known-answer vectors for the chaotic keystream (`test_keystream_known_answer`).

**GS/UAV synchronization.** The chaotic keystream is computed in double-precision floating point; the GS and the UAV must produce exactly the same bytes. The known-answer vectors were obtained on Linux x86-64 with Python 3.11 and 3.13. Run `python -m pytest -q tests/test_media.py -k known_answer` on both the GS and the UAV: if the test passes on both machines, they generate identical keystreams.

### 4. Timing measurements

```bash
python -m pq_uav_auth.bench --runs 100 --tcp --out results_gs.json        # on the GS
python -m pq_uav_auth.bench --runs 100 --tcp --out results_uav.json       # on the UAV
```

The script measures each primitive (key generation, encapsulation, decapsulation, signing, verification, ECDH, AES-GCM, HKDF), the complete handshake of each variant (GS-side and UAV-side computation, message sizes, and optionally over local TCP) and data encryption (chaotic keystream, Arnold, XOR, full frame, telemetry). The JSON file also records the environment (Python, liboqs and `cryptography` versions, processor). Each value is a mean, with standard deviation and median. Timings depend on the hardware, the library versions and their build options.

## Mapping between the code and the article

| Article | Code |
|---|---|
| Notation table | variable names in `protocol.py` |
| Phase 0, initialization | `keys.provision`, `python -m pq_uav_auth.provision` |
| Message 1: (C_K, K) = Kyber.Encap(PK_UAV), C_GS = AES.Enc(K, N_GS ‖ T_GS) | `GroundStation.message1` |
| Message 2: K = Kyber.Decap(SK_UAV, C_K), C_UAV = AES.Enc(K, N_GS ‖ N_UAV ‖ T_UAV) | `Uav.process_message1` |
| GS checks (freshness, echoed nonce, timestamp equality) | `GroundStation.process_message2` |
| Role of the cleartext timestamps, ΔT = 5 s | `_Party._fresh`, option `--window` |
| Phase 2: K_ses = KDF({S}_x ‖ N_GS ‖ N_UAV ‖ K) | `protocol.derive_session_key` |
| Variant 1 (Kyber-Dilithium) | `--variant dilithium`, `primitives.MLDSA44` |
| Variant 2 (Kyber-ECDSA, secp256r1) | `--variant ecdsa`, `primitives.ECDSAP256` |
| Variant 3 (Kyber-Ed25519) | `--variant ed25519`, `primitives.Ed25519` |
| Perfect forward secrecy, renewal of the Kyber key pair every N sessions | `session.uav_session` / `gs_session`, option `--renew-every` |
| Replay attack protection | freshness window + `protocol.ReplayCache` |
| Experimental setup (liboqs, ML-KEM-512, ML-DSA-44) | `primitives.py`, `bench.py` |
| Session key utilization and chaotic key generation | `media.SessionContext`, `chaos.initial_conditions` |
| Generator 1 (Lorenz), generator 2 (unified system, choice of a) | `chaos.ChaoticKeystream`, `chaos.unified_parameter` |
| Multimedia stream encryption, stage 1 (Arnold) and parameters (a, b, r) | `arnold.py`, `ArnoldParams.from_key` |
| Stage 2 (XOR with the next keystream segment) | `media.FrameEncryptor` / `FrameDecryptor` |
| GPS and IMU data encryption (AES-CBC, AES-GCM, chaotic XOR) | `media.Telemetry`, `media.TelemetryChaos`, `session.py` |
| Field-size table, communication overhead | `GroundStation.m1_len` / `m2_len`, `tests/test_protocol.py` |
| Computational cost analysis | `python -m pq_uav_auth.bench` |

### Message format (bytes)

| Field | Size |
|---|---|
| T_GS, T_UAV (in clear, and inside the encrypted payload) | 8 (Unix milliseconds, big-endian) |
| N_GS, N_UAV | 16 |
| C_K (ML-KEM-512) | 768 |
| AES-GCM IV + tag | 12 + 16 |
| σ: ML-DSA-44 / ECDSA (r ‖ s) / Ed25519 | 2420 / 64 / 64 |
| Message 1 = T_GS ‖ C_K ‖ C_GS | 828 (core), 3248 (Dilithium), 892 (ECDSA, Ed25519) |
| Message 2 = T_UAV ‖ C_UAV | 76 (core), 2496 (Dilithium), 140 (ECDSA, Ed25519) |

Over TCP, each message is prefixed with its length (4 bytes). Over the serial link, 2 synchronization bytes and a CRC32 are added.

## Implementation notes

These choices are not specified in the article, or refine it:

1. **liboqs version.** Tested with liboqs and liboqs-python 0.17.0, which implement the final FIPS 203 and FIPS 204 standards (same key, ciphertext and signature sizes as the earlier drafts). The oldest `liboqs-python` release available on PyPI is 0.16. Algorithm names are resolved at run time (`ML-KEM-512`, then the older names), so other liboqs builds can be used.
2. **KDF.** HKDF-SHA256. The input keying material is exactly `{S}_x ‖ N_GS ‖ N_UAV ‖ K`; the `info` field contains a protocol label, the variant and SHA-256(M1 ‖ M2), which binds the key to the exchanged messages.
3. **AES.** AES-256-GCM (K is 256 bits) with a random 12-byte IV. The associated data contain the message label, the variant and the cleartext timestamp; the timestamp equality check described in the article is also performed. Message sizes are unchanged.
4. **Key separation.** One subkey per use is derived from `K_ses` with HKDF (AES channel, AES-CBC telemetry, video keystream, telemetry keystream, Arnold parameters). With a shared key, the unified system with a = 0 coincides with the Lorenz system, so the two generators would otherwise produce the same keystream.
5. **Choice of a in the unified system.** a = 0 for x0 ≤ 4, a = 0.8 for 4 < x0 ≤ 7, and a = 1 for x0 > 7 (the initial-condition formula gives x0 ∈ (0, 10]).
6. **Arnold parameters.** The matrix is [[1, a], [b, ab+1]] as in the article, with a, b and r derived from the key bits as in the article. Two safeguards are added: a, b, r ≥ 1 (with a = b = 0 the map is the identity), and r is reduced modulo the period of the map (at least 1), because when r is a multiple of the period (which can be as short as 6 for N = 300) the image would be left unchanged.
7. **Chaotic generator.** Initial conditions follow the article's formula (three 21-bit blocks of the key). Integration uses fourth-order Runge-Kutta, step 0.01, 3,000 warm-up steps, and 6 bytes per step (the 16 bits of weight 2^-25 to 2^-40 of |x|, |y|, |z|). The generator state keeps evolving across frames, so each keystream segment is used once. The keystream does not depend on the data and can be generated in advance.
8. **Video.** Arnold and XOR are applied to raw pixels; frames are resized to N × N.
9. **Additional protections.** A replay cache on the UAV side during the freshness window; frame counters and a counter-based AES-GCM channel after authentication. Kyber key renewal follows the article; Python cannot guarantee that the old key is wiped from memory, but it is removed from the key file.

## Credits

The code in this repository was written for this project and does not reuse third-party code. It relies on the following libraries, installed separately:

- liboqs and liboqs-python, Open Quantum Safe project (MIT license): ML-KEM-512 and ML-DSA-44;
- `cryptography`, Python Cryptographic Authority (Apache 2.0 / BSD licenses): ECDSA, Ed25519, ECDH, AES, HKDF;
- NumPy (BSD license); optionally OpenCV and pyserial.

## License

MIT, see `LICENSE`.
