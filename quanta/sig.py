"""XMSS-lite stateful hash-based signatures (RFC 8391 family, simplified).

Each account keypair is a Merkle tree of 2^HEIGHT WOTS+ one-time keys.
Signing consumes one leaf.  This is *the* production-grade post-quantum
signature family (SLH-DSA / XMSS are already standardized; QRL uses XMSS),
with the classic caveat that the secret must never sign twice from the same
leaf — the Ledger tracks (root, leaf) pairs for exactly that reason.
"""
from __future__ import annotations

import os

from .hashing import shake, encode, decode
from .merkle import MerkleTree, merkle_verify
from .wots import wots_pk_leaf, wots_sign, wots_pk_from_sig, LEN

HEIGHT = 8  # 256 one-time keys per account


def sig_to_blob(sig: dict) -> bytes:
    """Canonical blob, self-describing: b'\\x01' prefix = XMSS (stateful);
    sphincs.py uses b'\\x02' = SLH-lite (stateless)."""
    return b"\x01" + encode([sig["leaf"], b"".join(sig["wots"]),
                             b"".join(sig["auth"])])


def blob_to_sig(blob: bytes) -> dict:
    if not blob.startswith(b"\x01"):
        raise ValueError("not an XMSS blob (missing \\x01 tag)")
    leaf, wots_bytes, auth_bytes = decode(blob[1:])
    if not isinstance(leaf, int) or not isinstance(wots_bytes, bytes) \
            or not isinstance(auth_bytes, bytes):
        raise ValueError("bad signature blob")
    if len(wots_bytes) != LEN * 32:
        raise ValueError("bad WOTS signature length")
    return {
        "leaf": leaf,
        "wots": [wots_bytes[i * 32 : (i + 1) * 32] for i in range(LEN)],
        "auth": [auth_bytes[i * 32 : (i + 1) * 32]
                 for i in range(len(auth_bytes) // 32)],
    }


class SigKeyPair:
    """Stateful XMSS-lite account keypair."""

    def __init__(self, seed: bytes, height: int = HEIGHT):
        self.seed = seed
        self.height = height
        self.next_leaf = 0
        leaf_pks = [wots_pk_leaf(seed, i) for i in range(1 << height)]
        self.tree = MerkleTree(leaf_pks)

    @property
    def pub(self) -> bytes:
        return self.tree.root

    def sign(self, msg: bytes) -> dict:
        if self.next_leaf >= 1 << self.height:
            raise RuntimeError("XMSS key exhausted — generate a new key")
        leaf = self.next_leaf
        sig = {
            "leaf": leaf,
            "wots": wots_sign(msg, self.seed, leaf),
            "auth": self.tree.path(leaf),
        }
        self.next_leaf += 1
        return sig


def verify(root: bytes, msg: bytes, sig: dict, height: int = HEIGHT) -> bool:
    """Verify an XMSS-lite signature against a Merkle root."""
    try:
        leaf = sig["leaf"]
        if not (0 <= leaf < 1 << height):
            return False
        auth = sig["auth"]
        if len(auth) != height:
            return False
        leaf_pk = wots_pk_from_sig(sig["wots"], msg, leaf)
        return merkle_verify(leaf_pk, leaf, auth, root)
    except (KeyError, TypeError, ValueError):
        return False


def verify_blob(root: bytes, msg: bytes, blob: bytes) -> bool:
    """Verify an XMSS blob (prefix \\x01); height inferred from the auth path."""
    try:
        sig = blob_to_sig(blob)
        height = len(sig["auth"])
        if height < 1:
            return False
        return verify(root, msg, sig, height=height)
    except Exception:
        return False


def verify_sig_blob(pub: bytes, msg: bytes, blob: bytes) -> bool:
    """Dispatcher: verify a self-describing signature blob of either family
    (\\x01 = XMSS stateful, \\x02 = SLH-lite stateless).  Used by the VM's
    CHECKSIG, deposit checks, and certificate finalization."""
    if not isinstance(blob, bytes) or len(blob) < 2:
        return False
    if blob[:1] == b"\x02":
        from . import sphincs
        return sphincs.verify_blob(pub, msg, blob)
    return verify_blob(pub, msg, blob)
