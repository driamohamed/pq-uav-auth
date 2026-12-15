"""Helpers shared by the command-line tools (argparse + JSON file)."""

from __future__ import annotations

import argparse
import json
import sys

from . import VARIANTS


def parse_args(parser: argparse.ArgumentParser, argv=None) -> argparse.Namespace:
    """--config file.json supplies default values; the command line takes precedence.
    JSON keys use the option names (with dashes or underscores)."""
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config")
    known, _ = pre.parse_known_args(argv)
    if known.config:
        with open(known.config, encoding="utf-8") as f:
            cfg = json.load(f)
        valid = {a.dest for a in parser._actions}
        defaults = {}
        for k, v in cfg.items():
            dest = k.replace("-", "_")
            if dest not in valid:
                sys.exit(f"unknown option in {known.config}: {k}")
            defaults[dest] = v
        parser.set_defaults(**defaults)
        for a in parser._actions:               # an option supplied by the JSON file is no longer required
            if a.dest in defaults:
                a.required = False
    return parser.parse_args(argv)


def add_common(parser: argparse.ArgumentParser, role: str) -> None:
    parser.add_argument("--config", help="JSON options file (see examples/)")
    parser.add_argument("--keys", required=True, help=f"{role.upper()} key file (created by provision)")
    parser.add_argument("--variant", choices=VARIANTS, default="ed25519",
                        help="core = Kyber-ECDH; dilithium / ecdsa / ed25519 = variants 1 to 3")
    parser.add_argument("--transport", choices=("tcp", "serial"), default="tcp")
    parser.add_argument("--host", help="IP address or host name (TCP): address to listen on or of the peer")
    parser.add_argument("--port", type=int, help="TCP port")
    parser.add_argument("--tcp-mode", choices=("listen", "connect"),
                        help="listen or connect (default: the GS listens, the UAV connects)")
    parser.add_argument("--serial-device", help="serial port name of the radio module (Linux or Windows) for --transport serial")
    parser.add_argument("--baudrate", type=int, default=115200)
    parser.add_argument("--window", type=float, default=5.0, help="freshness window Delta_T in seconds")
    parser.add_argument("--video-system", choices=("lorenz", "unified"), default="unified",
                        help="chaotic generator for the video stream")
    parser.add_argument("--telemetry-system", choices=("lorenz", "unified"), default="lorenz",
                        help="chaotic generator for telemetry (chaos mode)")


def open_transport(args, default_mode: str):
    from .transport import SerialTransport, TcpTransport

    if args.transport == "serial":
        if not args.serial_device:
            sys.exit("--serial-device is required with --transport serial")
        return SerialTransport(args.serial_device, args.baudrate)
    if not args.host or not args.port:
        sys.exit("--host and --port are required with --transport tcp")
    mode = args.tcp_mode or default_mode
    if mode == "listen":
        print(f"[tcp] listening on {args.host}:{args.port}")
        return TcpTransport.listen(args.host, args.port)
    print(f"[tcp] connecting to {args.host}:{args.port}")
    return TcpTransport.connect(args.host, args.port)
