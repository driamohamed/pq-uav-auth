"""Phase 0: generate the long-term keys of the GS and the UAV.

    python -m pq_uav_auth.provision --out-dir keys/

Creates keys/gs_keys.json and keys/uav_keys.json. Copy uav_keys.json to the UAV
over a secure channel (USB drive, cable), never over the network.
"""

from __future__ import annotations

import argparse
import os

from . import keys as K
from . import primitives as P


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--force", action="store_true", help="overwrite existing keys")
    a = ap.parse_args(argv)
    gs_path = os.path.join(a.out_dir, "gs_keys.json")
    uav_path = os.path.join(a.out_dir, "uav_keys.json")
    if not a.force and (os.path.exists(gs_path) or os.path.exists(uav_path)):
        raise SystemExit("keys already exist (use --force to replace them)")
    gs, uav = K.provision()
    K.save(gs, gs_path)
    K.save(uav, uav_path)
    print(f"KEM: {P.kem_alg_name()}  signatures: {', '.join(K.SIG_SCHEMES)} ({P.sig_alg_name()})")
    print(f"GS keys  -> {gs_path}\nUAV keys -> {uav_path}")


if __name__ == "__main__":
    main()
