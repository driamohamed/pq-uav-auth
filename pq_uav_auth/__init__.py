"""pq-uav-auth: hybrid post-quantum authentication between a UAV and a ground station (GS).

Reference implementation of the protocol described in the article
(Kyber/ML-KEM-512 + ECDH P-256, ML-DSA-44 / ECDSA P-256 / Ed25519 signatures,
chaotic encryption of multimedia streams).
"""

__version__ = "1.0.0"

VARIANTS = ("core", "dilithium", "ecdsa", "ed25519")
