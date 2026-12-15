import os
import socket
import threading

import numpy as np
import pytest

from pq_uav_auth import chaos
from pq_uav_auth import keys as K
from pq_uav_auth.arnold import ArnoldParams, scramble, unscramble
from pq_uav_auth.media import (FrameDecryptor, FrameEncryptor, KeystreamSyncError, SecureChannel,
                               SessionContext, TelemetryChaos)
from pq_uav_auth.protocol import GroundStation, Uav, gs_handshake, uav_handshake
from pq_uav_auth.session import gs_session, synthetic_frames, uav_session
from pq_uav_auth.uav import fake_telemetry
from pq_uav_auth.transport import TcpTransport


def test_initial_conditions_follow_article_formula():
    key = bytes([0xFF] * 32)
    assert chaos.initial_conditions(key) == (10.0 * (2 ** 21) / 2 ** 21,) * 3
    key = bytes(32)
    assert chaos.initial_conditions(key) == (10.0 / 2 ** 21,) * 3
    assert chaos.unified_parameter(3.9) == 0.0
    assert chaos.unified_parameter(5.0) == 0.8
    assert chaos.unified_parameter(9.5) == 1.0


def test_keystream_deterministic_and_never_repeats():
    key = os.urandom(32)
    a, b = chaos.ChaoticKeystream(key), chaos.ChaoticKeystream(key)
    s1, s2 = a.next(4096), a.next(4096)
    assert s1 + s2 == b.next(8192)          # same key -> same stream (GS/UAV synchronisation)
    assert s1 != s2                          # successive segments differ
    other = chaos.ChaoticKeystream(bytes([key[0] ^ 0x80]) + key[1:]).next(4096)
    assert other != s1                       # key sensitivity


@pytest.mark.parametrize("n", [64, 300])
def test_arnold_is_a_bijection(n):
    img = np.random.default_rng(1).integers(0, 256, (n, n, 3), dtype=np.uint8)
    p = ArnoldParams.from_key(os.urandom(32))
    s = scramble(img, p)
    assert not np.array_equal(s, img)
    assert np.array_equal(unscramble(s, p), img)


def test_arnold_never_identity():
    from pq_uav_auth.arnold import effective_rounds, period
    for n in (64, 300):
        for a in range(1, 16):
            for b in range(1, 16):
                for r in (1, period(n, a, b), 2 * period(n, a, b)):
                    assert effective_rounds(n, ArnoldParams(a, b, r)) % period(n, a, b) != 0


def test_arnold_rejects_non_square():
    with pytest.raises(ValueError):
        scramble(np.zeros((10, 12, 3), np.uint8), ArnoldParams(1, 1, 1))


def test_frame_roundtrip_and_counter():
    ctx_u, ctx_g = SessionContext(bytes(range(32))), SessionContext(bytes(range(32)))
    enc, dec = FrameEncryptor(ctx_u), FrameDecryptor(ctx_g)
    frames = list(synthetic_frames(64, 4))
    cts = [enc.encrypt(f) for f in frames]
    # two identical frames give different ciphertexts (no keystream reuse)
    c_same1 = enc.encrypt(frames[0])[1]
    c_same2 = enc.encrypt(frames[0])[1]
    assert c_same1 != c_same2
    for f, (c, data) in zip(frames, cts):
        assert np.array_equal(dec.decrypt(c, data, f.shape), f)
    with pytest.raises(KeystreamSyncError):  # replay of an already decrypted frame
        dec.decrypt(cts[0][0], cts[0][1], frames[0].shape)


def test_lost_frame_is_skipped():
    k = os.urandom(32)
    enc, dec = FrameEncryptor(SessionContext(k)), FrameDecryptor(SessionContext(k))
    frames = list(synthetic_frames(32, 3))
    cts = [enc.encrypt(f) for f in frames]
    c, data = cts[2]                         # frame 1 is lost
    assert np.array_equal(dec.decrypt(c, data, frames[2].shape), frames[2])


def test_wrong_session_key_does_not_decrypt():
    enc = FrameEncryptor(SessionContext(os.urandom(32)))
    dec = FrameDecryptor(SessionContext(os.urandom(32)))
    f = next(iter(synthetic_frames(32, 1)))
    c, data = enc.encrypt(f)
    assert not np.array_equal(dec.decrypt(c, data, f.shape), f)


def test_subkeys_are_separated():
    ctx = SessionContext(os.urandom(32), "unified", "unified")
    assert len(set(ctx.keys.values())) == len(ctx.keys)
    video = FrameEncryptor(ctx).ks.next(64)
    tel = TelemetryChaos(ctx).ks.next(64)
    assert video != tel


def test_secure_channel_rejects_replay():
    k = os.urandom(32)
    u, g = SecureChannel(SessionContext(k), "uav"), SecureChannel(SessionContext(k), "gs")
    blob = u.seal(0x10, b"hello")
    assert g.open(0x10, blob) == b"hello"
    with pytest.raises(KeystreamSyncError):
        g.open(0x10, blob)


@pytest.mark.parametrize("mode", ["aes-gcm", "aes-cbc", "chaos"])
def test_full_session_with_rekey(tmp_path, mode):
    gs_keys, uav_keys = K.provision(schemes=("ed25519",))
    K.save(gs_keys, str(tmp_path / "gs.json"))
    K.save(uav_keys, str(tmp_path / "uav.json"))
    old_pk = uav_keys.kem_pk
    gs, uav = GroundStation(gs_keys, "ed25519"), Uav(uav_keys, "ed25519")
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]
    frames = list(synthetic_frames(48, 3))
    got, out = [], {}

    def run_uav():
        tr = TcpTransport.connect("127.0.0.1", port)
        s = uav_handshake(tr, uav)
        out["u"] = uav_session(tr, s, uav_keys, telemetry=list(fake_telemetry(4)), telemetry_mode=mode,
                               frames=frames, renew_every=1, on_rekeyed=uav.reload_kem_key)
        tr.close()

    th = threading.Thread(target=run_uav); th.start()
    conn, _ = srv.accept(); srv.close()
    tr = TcpTransport(conn)
    s = gs_handshake(tr, gs)
    st = gs_session(tr, s, gs_keys, on_frame=lambda i, f: got.append(f))
    th.join(20); tr.close()
    assert [t.pack() for t in st.telemetry] == [t.pack() for t in out["u"].telemetry]
    assert all(np.array_equal(a, b) for a, b in zip(frames, got)) and len(got) == 3
    # renewal: new PK_UAV saved on both sides, and the next session works
    assert st.rekeyed and out["u"].rekeyed
    assert K.load_gs(str(tmp_path / "gs.json")).peer_kem_pk == K.load_uav(str(tmp_path / "uav.json")).kem_pk != old_pk
    m2, su = uav.process_message1(gs.message1())
    assert gs.process_message2(m2).k_ses == su.k_ses


# Known-answer vectors for the chaotic keystream (truncated SHA-256 of the first 200,000 bytes).
# Run this test on the GS AND on the UAV: if it passes on both, the two machines
# produce exactly the same keystream (synchronisation guaranteed).
KAT = [
    ("lorenz", bytes(range(32)), "8560ac0b64d933ba"),
    ("lorenz", bytes([0xAB] * 32), "da032a044d33ddf5"),
    ("unified", bytes([0xAB] * 32), "fb3122d92936ba4f"),
    ("unified", bytes([7] * 32), "750eacaff9b22ece"),
]


@pytest.mark.parametrize("system,key,digest", KAT)
def test_keystream_known_answer(system, key, digest):
    import hashlib
    assert hashlib.sha256(chaos.ChaoticKeystream(key, system).next(200000)).hexdigest()[:16] == digest
