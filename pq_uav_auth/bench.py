"""Execution time measurements (primitives, complete handshake, data encryption).

    python -m pq_uav_auth.bench --runs 100 --out results.json

Run it on the GS and on the UAV (e.g. a Raspberry Pi).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import statistics
import sys
import threading
import time

import numpy as np

from . import VARIANTS
from . import keys as K
from . import primitives as P
from .arnold import scramble
from .chaos import ChaoticKeystream
from .media import FrameEncryptor, SessionContext, TelemetryChaos, TELEMETRY_LEN
from .protocol import GroundStation, Uav, gs_handshake, uav_handshake
from .transport import TcpTransport


def measure(fn, runs: int, warmup: int = 3):
    for _ in range(warmup):
        fn()
    xs = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        xs.append((time.perf_counter() - t0) * 1000)
    return {"mean_ms": statistics.fmean(xs), "std_ms": statistics.pstdev(xs),
            "median_ms": statistics.median(xs), "min_ms": min(xs), "runs": runs}


def bench_primitives(runs: int) -> dict:
    res = {}
    kem = P.MLKEM512()
    pk, sk = kem.keygen()
    ct, _ = kem.encap(pk)
    dec = kem.decapsulator(sk)
    res["ML-KEM-512 keygen"] = measure(kem.keygen, runs)
    res["ML-KEM-512 encaps"] = measure(lambda: kem.encap(pk), runs)
    res["ML-KEM-512 decaps"] = measure(lambda: dec.decap(ct), runs)
    msg = os.urandom(40)          # N_GS || N_UAV || T_UAV
    for name in K.SIG_SCHEMES:
        s = P.signature_scheme(name)
        spk, ssk = s.keygen()
        priv, pub = s.load_private(ssk), s.load_public(spk)
        sig = s.sign(priv, msg)
        res[f"{name} keygen"] = measure(s.keygen, runs)
        res[f"{name} sign"] = measure(lambda: s.sign(priv, msg), runs)
        res[f"{name} verify"] = measure(lambda: s.verify(pub, msg, sig), runs)
    q1, d1 = P.ecdh_keygen()
    q2, _ = P.ecdh_keygen()
    a, b = P.ecdh_load_private(d1), P.ecdh_load_public(q2)
    res["ECDH P-256 shared secret"] = measure(lambda: P.ecdh_shared_x(a, b), runs)
    key = os.urandom(32)
    pt = os.urandom(40)
    blob = P.aes_gcm_encrypt(key, pt)
    res["AES-256-GCM enc (40 B)"] = measure(lambda: P.aes_gcm_encrypt(key, pt), runs)
    res["AES-256-GCM dec (40 B)"] = measure(lambda: P.aes_gcm_decrypt(key, blob), runs)
    ikm = os.urandom(32 + 16 + 16 + 32)
    res["HKDF-SHA256 (K_ses)"] = measure(lambda: P.hkdf(ikm, b"info"), runs)
    return res


def bench_handshakes(runs: int, variants, tcp: bool) -> dict:
    gs_keys, uav_keys = K.provision()
    res = {}
    for v in variants:
        gs = GroundStation(gs_keys, v)
        uav = Uav(uav_keys, v)
        t_gs1, t_uav, t_gs2, sizes = [], [], [], None
        for i in range(runs + 3):
            t0 = time.perf_counter(); m1 = gs.message1(); t1 = time.perf_counter()
            m2, su = uav.process_message1(m1); t2 = time.perf_counter()
            sg = gs.process_message2(m2); t3 = time.perf_counter()
            assert sg.k_ses == su.k_ses
            if i >= 3:
                t_gs1.append((t1 - t0) * 1000); t_uav.append((t2 - t1) * 1000); t_gs2.append((t3 - t2) * 1000)
            sizes = (len(m1), len(m2))
        r = {"gs_message1_ms": statistics.fmean(t_gs1), "uav_compute_ms": statistics.fmean(t_uav),
             "gs_message2_ms": statistics.fmean(t_gs2),
             "total_compute_ms": statistics.fmean(a + b + c for a, b, c in zip(t_gs1, t_uav, t_gs2)),
             "uav_compute_std_ms": statistics.pstdev(t_uav),
             "message1_bytes": sizes[0], "message2_bytes": sizes[1], "total_bytes": sizes[0] + sizes[1],
             "runs": runs}
        if tcp:
            r["tcp_loopback_ms"] = _tcp_loopback(gs, uav, max(5, runs // 5))
        res[v] = r
    return res


def _tcp_loopback(gs, uav, runs: int) -> float:
    """Complete handshake over a local TCP connection (127.0.0.1)."""
    times = []
    for _ in range(runs):
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        port = srv.getsockname()[1]
        th = threading.Thread(target=lambda: uav_handshake(TcpTransport.connect("127.0.0.1", port), uav))
        th.start()
        conn, _ = srv.accept(); srv.close()
        tr = TcpTransport(conn)
        s = gs_handshake(tr, gs)
        th.join(); tr.close()
        times.append(s.timings_ms["gs_wall_clock"])
    return statistics.fmean(times)


def bench_media(runs: int, size: int) -> dict:
    res = {}
    ctx = SessionContext(os.urandom(32))
    frame = np.random.default_rng(0).integers(0, 256, (size, size, 3), dtype=np.uint8)
    n = frame.nbytes
    for system in ("lorenz", "unified"):
        ks = ChaoticKeystream(os.urandom(32), system)
        res[f"chaos keystream {system} ({n} B)"] = measure(lambda: ks.next(n), runs, warmup=1)
    seg = np.frombuffer(os.urandom(n), dtype=np.uint8)
    res[f"Arnold scramble {size}x{size}x3"] = measure(lambda: scramble(frame, ctx.arnold), runs)
    res[f"XOR {n} B"] = measure(lambda: np.bitwise_xor(frame.reshape(-1), seg), runs)
    enc = FrameEncryptor(ctx)
    res[f"frame encrypt total {size}x{size}x3"] = measure(lambda: enc.encrypt(frame), runs, warmup=1)
    pkt = os.urandom(TELEMETRY_LEN)
    key = ctx.keys["telemetry_cbc"]
    res[f"telemetry AES-GCM ({TELEMETRY_LEN} B)"] = measure(lambda: P.aes_gcm_encrypt(key, pkt), runs * 10)
    res[f"telemetry AES-CBC ({TELEMETRY_LEN} B)"] = measure(lambda: P.aes_cbc_encrypt(key, pkt), runs * 10)
    tc = TelemetryChaos(ctx)
    res[f"telemetry chaos XOR ({TELEMETRY_LEN} B, keystream included)"] = measure(lambda: tc.encrypt(pkt), runs * 10)
    return res


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=int, default=100)
    ap.add_argument("--media-runs", type=int, default=10)
    ap.add_argument("--frame-size", type=int, default=300)
    ap.add_argument("--variants", nargs="+", choices=VARIANTS, default=list(VARIANTS))
    ap.add_argument("--tcp", action="store_true", help="also measure the handshake over local TCP")
    ap.add_argument("--skip-media", action="store_true")
    ap.add_argument("--out", help="JSON results file")
    a = ap.parse_args(argv)

    env = {"python": sys.version.split()[0], "implementation": platform.python_implementation(),
           "machine": platform.machine(), "system": f"{platform.system()} {platform.release()}",
           "processor": platform.processor(), "kem": P.kem_alg_name(), "ml-dsa": P.sig_alg_name(),
           **P.library_versions()}
    print("Environment:", json.dumps(env, ensure_ascii=False))
    out = {"environment": env, "primitives": bench_primitives(a.runs)}
    print("\n== Primitives (ms) ==")
    for k, v in out["primitives"].items():
        print(f"  {k:<32} mean {v['mean_ms']:8.3f}  std {v['std_ms']:7.3f}  median {v['median_ms']:8.3f}")
    out["handshake"] = bench_handshakes(a.runs, a.variants, a.tcp)
    print("\n== Complete handshake (computation, ms) ==")
    for v, r in out["handshake"].items():
        line = (f"  {v:<10} GS M1 {r['gs_message1_ms']:7.3f} | UAV {r['uav_compute_ms']:7.3f} | "
                f"GS M2 {r['gs_message2_ms']:7.3f} | total {r['total_compute_ms']:7.3f} | "
                f"M1 {r['message1_bytes']} B, M2 {r['message2_bytes']} B")
        if "tcp_loopback_ms" in r:
            line += f" | local TCP {r['tcp_loopback_ms']:.3f}"
        print(line)
    if not a.skip_media:
        out["media"] = bench_media(a.media_runs, a.frame_size)
        print("\n== Data encryption (ms) ==")
        for k, v in out["media"].items():
            print(f"  {k:<52} mean {v['mean_ms']:9.3f}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2, ensure_ascii=False)
        print(f"\nresults -> {a.out}")


if __name__ == "__main__":
    main()
