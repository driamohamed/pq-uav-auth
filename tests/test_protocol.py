import copy
import socket
import threading
import time

import pytest

from pq_uav_auth import VARIANTS
from pq_uav_auth import keys as K
from pq_uav_auth.protocol import GroundStation, ProtocolError, Uav, gs_handshake, uav_handshake
from pq_uav_auth.transport import TcpTransport

# Sizes from the article's "Field sizes" table
ARTICLE_SIZES = {"dilithium": (3248, 2496), "ecdsa": (892, 140), "ed25519": (892, 140)}


def flip(b: bytes, i: int) -> bytes:
    x = bytearray(b)
    x[i] ^= 0x01
    return bytes(x)


@pytest.mark.parametrize("variant", VARIANTS)
def test_handshake_in_memory(provisioned, variant):
    gs_keys, uav_keys = provisioned
    gs, uav = GroundStation(gs_keys, variant), Uav(uav_keys, variant)
    m1 = gs.message1()
    m2, su = uav.process_message1(m1)
    sg = gs.process_message2(m2)
    assert sg.k_ses == su.k_ses and len(sg.k_ses) == 32
    assert sg.transcript_hash == su.transcript_hash
    if variant in ARTICLE_SIZES:
        assert (len(m1), len(m2)) == ARTICLE_SIZES[variant]


@pytest.mark.parametrize("variant", VARIANTS)
def test_handshake_tcp_loopback(provisioned, variant):
    gs_keys, uav_keys = provisioned
    gs, uav = GroundStation(gs_keys, variant), Uav(uav_keys, variant)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    out = {}

    def run_uav():
        tr = TcpTransport.connect("127.0.0.1", port)
        out["uav"] = uav_handshake(tr, uav)
        tr.close()

    th = threading.Thread(target=run_uav)
    th.start()
    conn, _ = srv.accept()
    srv.close()
    tr = TcpTransport(conn)
    sg = gs_handshake(tr, gs)
    th.join(10)
    tr.close()
    assert sg.k_ses == out["uav"].k_ses


def test_session_keys_differ_between_sessions(provisioned):
    gs_keys, uav_keys = provisioned
    gs, uav = GroundStation(gs_keys, "ed25519"), Uav(uav_keys, "ed25519")
    keys = set()
    for _ in range(3):
        m2, _ = uav.process_message1(gs.message1())
        keys.add(gs.process_message2(m2).k_ses)
    assert len(keys) == 3


@pytest.mark.parametrize("variant", VARIANTS)
def test_tampered_message1_rejected(provisioned, variant):
    gs_keys, uav_keys = provisioned
    gs = GroundStation(gs_keys, variant)
    m1 = gs.message1()
    for pos in (10, 8 + 768 + 5, len(m1) - 1):       # C_K, C_GS, tag
        with pytest.raises(ProtocolError):
            Uav(uav_keys, variant).process_message1(flip(m1, pos))


@pytest.mark.parametrize("variant", VARIANTS)
def test_tampered_message2_rejected(provisioned, variant):
    gs_keys, uav_keys = provisioned
    gs, uav = GroundStation(gs_keys, variant), Uav(uav_keys, variant)
    m2, _ = uav.process_message1(gs.message1())
    with pytest.raises(ProtocolError):
        gs.process_message2(flip(m2, 20))


def test_modified_cleartext_timestamp_rejected(provisioned):
    gs_keys, uav_keys = provisioned
    gs, uav = GroundStation(gs_keys, "ed25519"), Uav(uav_keys, "ed25519")
    m1 = gs.message1()
    with pytest.raises(ProtocolError):
        uav.process_message1(flip(m1, 7))     # last byte of T_GS (1 ms difference)


def test_stale_message_rejected(provisioned):
    gs_keys, uav_keys = provisioned
    past = lambda: time.time() - 60
    m1 = GroundStation(gs_keys, "ed25519", clock=past).message1()
    with pytest.raises(ProtocolError, match="window"):
        Uav(uav_keys, "ed25519").process_message1(m1)


def test_replayed_message1_rejected(provisioned):
    gs_keys, uav_keys = provisioned
    gs, uav = GroundStation(gs_keys, "core"), Uav(uav_keys, "core")
    m1 = gs.message1()
    uav.process_message1(m1)
    with pytest.raises(ProtocolError, match="replayed"):
        uav.process_message1(m1)


def test_wrong_signature_key_rejected(provisioned):
    gs_keys, uav_keys = provisioned
    rogue_gs, _ = K.provision()          # same UAV, but unknown GS signature key
    rogue_gs.peer_kem_pk = gs_keys.peer_kem_pk
    rogue_gs.peer_ecdh_q = gs_keys.peer_ecdh_q
    for v in ("dilithium", "ecdsa", "ed25519"):
        with pytest.raises(ProtocolError, match="signature"):
            Uav(uav_keys, v).process_message1(GroundStation(rogue_gs, v).message1())


def test_core_variant_wrong_ecdh_key_gives_different_key(provisioned):
    """Core protocol: a GS without d_GS obtains a different K_ses (implicit authentication)."""
    gs_keys, uav_keys = provisioned
    rogue = copy.deepcopy(gs_keys)
    rogue_gs, _ = K.provision()
    rogue.ecdh_d, rogue.ecdh_q = rogue_gs.ecdh_d, rogue_gs.ecdh_q
    gs, uav = GroundStation(rogue, "core"), Uav(uav_keys, "core")
    m2, su = uav.process_message1(gs.message1())
    assert gs.process_message2(m2).k_ses != su.k_ses


def test_variant_mismatch_rejected(provisioned):
    gs_keys, uav_keys = provisioned
    m1 = GroundStation(gs_keys, "ecdsa").message1()
    with pytest.raises(ProtocolError):
        Uav(uav_keys, "ed25519").process_message1(m1)


def test_message2_not_accepted_twice(provisioned):
    gs_keys, uav_keys = provisioned
    gs, uav = GroundStation(gs_keys, "ed25519"), Uav(uav_keys, "ed25519")
    m2, _ = uav.process_message1(gs.message1())
    gs.process_message2(m2)
    with pytest.raises(ProtocolError):
        gs.process_message2(m2)
