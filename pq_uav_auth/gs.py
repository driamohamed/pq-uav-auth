"""Ground station (GS): starts the authentication, then receives telemetry and video.

Example (Wi-Fi):
    python -m pq_uav_auth.gs --keys keys/gs_keys.json --variant ed25519 --host 0.0.0.0 --port 5000
"""

from __future__ import annotations

import argparse
import os

from . import keys as K
from .cli import add_common, open_transport, parse_args
from .protocol import GroundStation, ProtocolError, gs_handshake
from .session import gs_session


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common(ap, "gs")
    ap.add_argument("--sessions", type=int, default=1, help="number of successive sessions (TCP)")
    ap.add_argument("--show", action="store_true", help="display the decrypted video (OpenCV)")
    ap.add_argument("--save-dir", help="save the decrypted frames (PNG with OpenCV, otherwise .npy)")
    a = parse_args(ap, argv)

    keys = K.load_gs(a.keys)
    gs = GroundStation(keys, a.variant, window_s=a.window)
    cv2 = None
    if a.show or a.save_dir:
        try:
            import cv2  # type: ignore
        except ImportError:
            cv2 = None
    if a.save_dir:
        os.makedirs(a.save_dir, exist_ok=True)

    def on_frame(i, frame):
        if a.save_dir:
            path = os.path.join(a.save_dir, f"session{current[0]:03d}_frame_{i:05d}")
            if cv2 is not None:
                cv2.imwrite(path + ".png", frame[:, :, ::-1] if frame.shape[2] == 3 else frame)
            else:
                import numpy as np
                np.save(path + ".npy", frame)
        if a.show and cv2 is not None:
            cv2.imshow("GS - decrypted video", frame[:, :, ::-1])
            cv2.waitKey(1)

    current = [0]
    for n in range(a.sessions):
        current[0] = n + 1
        tr = open_transport(a, "listen")
        try:
            s = gs_handshake(tr, gs)
            print(f"[session {n + 1}] authentication succeeded ({a.variant}) in "
                  f"{s.timings_ms['gs_wall_clock']:.2f} ms; GS computation {s.timings_ms['gs_total']:.2f} ms")
            print(f"  K_ses fingerprint: {s.k_ses.hex()[:16]}...  (H(M1||M2) {s.transcript_hash.hex()[:16]}...)")
            st = gs_session(tr, s, keys, video_system=a.video_system, telemetry_system=a.telemetry_system,
                            on_frame=on_frame,
                            on_telemetry=lambda t: print(f"  telemetry: lat={t.lat:.6f} lon={t.lon:.6f} alt={t.alt:.1f}"))
            avg = sum(st.frame_ms) / len(st.frame_ms) if st.frame_ms else 0.0
            print(f"  {len(st.telemetry)} telemetry packets, {st.frames} frames "
                  f"(mean decryption {avg:.1f} ms/frame)" + ("; UAV Kyber key renewed" if st.rekeyed else ""))
        except ProtocolError as exc:
            print(f"[session {n + 1}] REJECTED: {exc}")
        finally:
            tr.close()
    if a.show and cv2 is not None:
        cv2.destroyAllWindows()


if __name__ == "__main__":
    main()
