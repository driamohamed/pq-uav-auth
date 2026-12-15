"""Drone (UAV): answers the authentication, then sends encrypted telemetry and video.

Example (Wi-Fi, Raspberry Pi):
    python -m pq_uav_auth.uav --keys keys/uav_keys.json --variant ed25519 --host <GS_IP_ADDRESS> --port 5000 \
        --frames 100 --video-source synthetic
"""

from __future__ import annotations

import argparse
import math
import time

from . import keys as K
from .cli import add_common, open_transport, parse_args
from .media import Telemetry
from .protocol import ProtocolError, Uav, uav_handshake
from .session import TELEMETRY_MODES, synthetic_frames, uav_session


def camera_frames(source: str, size: int, count: int):
    """Frames from a camera or a file, resized to size x size (RGB)."""
    if source == "picamera2":
        from picamera2 import Picamera2  # type: ignore
        cam = Picamera2()
        cam.configure(cam.create_video_configuration(main={"size": (640, 480), "format": "RGB888"}))
        cam.start()
        grab = lambda: cam.capture_array()
    else:
        import cv2  # type: ignore
        cap = cv2.VideoCapture(int(source[7:]) if source.startswith("camera:") else source)
        def grab():
            ok, f = cap.read()
            if not ok:
                raise StopIteration
            return f[:, :, ::-1]
    import cv2  # type: ignore
    for _ in range(count):
        try:
            f = grab()
        except StopIteration:
            return
        yield cv2.resize(f[:, :, :3], (size, size))


def fake_telemetry(n: int):
    for i in range(n):
        yield Telemetry(int(time.time() * 1000), 45.0 + 1e-5 * i, 0.0 + 1e-5 * i, 50.0 + 0.1 * i,
                        0.01 * math.sin(i), 0.01 * math.cos(i), 9.81, 0.0, 0.0, 0.001 * i)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_common(ap, "uav")
    ap.add_argument("--telemetry", type=int, default=5, help="number of GPS/IMU packets (simulated)")
    ap.add_argument("--telemetry-mode", choices=TELEMETRY_MODES, default="aes-gcm")
    ap.add_argument("--frames", type=int, default=10, help="number of video frames")
    ap.add_argument("--frame-size", type=int, default=300, help="N x N frames (300 in the article)")
    ap.add_argument("--video-source", default="synthetic",
                    help="synthetic | picamera2 | camera:<index> | <video file>")
    ap.add_argument("--renew-every", type=int, default=0,
                    help="renew the UAV's Kyber key pair every N sessions (1 = PFS; 0 = never)")
    a = parse_args(ap, argv)

    keys = K.load_uav(a.keys)
    uav = Uav(keys, a.variant, window_s=a.window)
    tr = open_transport(a, "connect")
    try:
        s = uav_handshake(tr, uav)
        print(f"authentication succeeded ({a.variant}); UAV computation {s.timings_ms['uav_total']:.2f} ms")
        print(f"K_ses fingerprint: {s.k_ses.hex()[:16]}...")
        frames = (synthetic_frames(a.frame_size, a.frames) if a.video_source == "synthetic"
                  else camera_frames(a.video_source, a.frame_size, a.frames))
        st = uav_session(tr, s, keys, telemetry=fake_telemetry(a.telemetry), telemetry_mode=a.telemetry_mode,
                         frames=frames, renew_every=a.renew_every, video_system=a.video_system,
                         telemetry_system=a.telemetry_system, on_rekeyed=uav.reload_kem_key)
        avg = sum(st.frame_ms) / len(st.frame_ms) if st.frame_ms else 0.0
        print(f"{len(st.telemetry)} packets sent ({a.telemetry_mode}), {st.frames} frames "
              f"(mean encryption {avg:.1f} ms/frame)" + ("; Kyber key pair renewed" if st.rekeyed else ""))
    except ProtocolError as exc:
        print(f"REJECTED: {exc}")
    finally:
        tr.close()


if __name__ == "__main__":
    main()
