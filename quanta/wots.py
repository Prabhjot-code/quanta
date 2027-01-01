"""WOTS+ one-time hash-based signatures (RFC 8391 simplified).

Hash-based signatures are the oldest and most conservative post-quantum
family: their security reduces to hash-function properties that quantum
computers attack only with Grover's quadratic speedup.  This is the same
family as SPHINCS+ / SLH-DSA (FIPS 205), the NIST post-quantum signature
standard chosen for "highest confidence" security.

Parameters here: n=32 (256-bit hash), Winternitz w=4 → 128 message chunks +
5 checksum chunks = 133 hash chains of length 3.
"""
from __future__ import annotations

from .hashing import shake, i2b

N = 32
W = 4
LEN1 = 128          # message chunks (256 bits / log2(4))
LEN2 = 5            # checksum chunks (covers up to 384 >= 3*128)
LEN = LEN1 + LEN2   # 133


def _prf(key: bytes, leaf: int, chain_idx: int) -> bytes:
    return shake(b"WOTS-PRF", key, i2b(leaf, 4), i2b(chain_idx, 2), outlen=N)


def _chain(x: bytes, steps: int, leaf: int, chain_idx: int) -> bytes:
    for _ in range(steps):
        x = shake(b"WOTS-CHAIN", i2b(leaf, 4), i2b(chain_idx, 2), x, outlen=N)
    return x


def _msg_hash(msg: bytes, leaf: int) -> bytes:
    return shake(b"WOTS-MSG", i2b(leaf, 4), msg, outlen=N)


def _chunks(m: bytes):
    """128 base-4 message chunks + 5 base-4 checksum chunks."""
    cs = []
    for byte in m:
        cs.extend([(byte >> 6) & 3, (byte >> 4) & 3, (byte >> 2) & 3, byte & 3])
    total = sum((W - 1) - c for c in cs)
    digits = []
    for _ in range(LEN2):
        digits.append(total % W)
        total //= W
    return cs + digits


def wots_pk_leaf(seed: bytes, leaf: int) -> bytes:
    """Compressed WOTS+ public key (the Merkle leaf) for one leaf index."""
    pubs = [_chain(_prf(seed, leaf, i), W - 1, leaf, i) for i in range(LEN)]
    return shake(b"WOTS-PK", i2b(leaf, 4), b"".join(pubs), outlen=N)


def wots_sign(msg: bytes, seed: bytes, leaf: int) -> list:
    m = _msg_hash(msg, leaf)
    chunks = _chunks(m)
    return [_chain(_prf(seed, leaf, i), chunks[i], leaf, i) for i in range(LEN)]


def wots_pk_from_sig(sig: list, msg: bytes, leaf: int) -> bytes:
    m = _msg_hash(msg, leaf)
    chunks = _chunks(m)
    pubs = [_chain(sig[i], (W - 1) - chunks[i], leaf, i) for i in range(LEN)]
    return shake(b"WOTS-PK", i2b(leaf, 4), b"".join(pubs), outlen=N)
