"""SLH-DSA-lite: STATELESS hash-based signatures (SPHINCS+/FIPS 205 family).

Why: XMSS keys are stateful — signing twice from the same leaf is a
catastrophic failure, and for an L2 operator that is a real footgun: a
restarted sequencer process that re-uses its saved state can double-sign a
certificate.  SPHINCS-style schemes remove ALL state: every signature is
derived from H(message) alone, so restarts, rollbacks, and concurrent
signers are all safe.

Construction (demo scale, same family as SLH-DSA):
  FORS  "Forest Of Random Subsets" — the few-time core: k=8 independent
        Merkle trees of 16 leaves; the message digest (public data!)
        selects one leaf per tree; the signature reveals those leaf
        values + auth paths.  FORS pk = H(R_0 ‖ … ‖ R_7).
  WOTS+ one-time signature over the FORS pk, authenticated by ONE Merkle
        tree of 2^TOP_HEIGHT WOTS+ keys (built at keygen).  The leaf is
        selected by a hash of the message — statelessness in one line.
  pub   root of the top Merkle tree (32 bytes, same shape as an XMSS root).

All verification uses only public data: leaf indices come from H(msg),
WOTS pks are recomputed from the signatures, and only the top root is
needed as the key.

Security shape (honest, DESIGN.md §9.6): unforgeability reduces to hash
properties (Grover-only, like the rest of Quanta).  The one-time leaf
space is 2^13 → birthday collisions on WOTS keys become likely after
~2^6.5 ≈ 90 signatures per key — a DEMO limit (real SLH-DSA spreads a
hypertree of height 60; the depth-12 demo cap was raised to 13 in v0.9 —
keygen cost scales with it, ~6 s once per key).  Signature ≈ 6 kB.
"""
from __future__ import annotations

import os

from .hashing import shake, encode, i2b, b2i
from .wots import wots_sign, wots_pk_from_sig, wots_pk_leaf, LEN
from .merkle import MerkleTree, merkle_verify

TOP_HEIGHT = 13            # 8192 one-time WOTS keys in the top Merkle tree
FORS_TREES = 8              # k
FORS_LEAVES = 16            # t = 2^4 leaves per FORS tree (a = 4 bits)
FORS_HEIGHT = 4             # log2(FORS_LEAVES)

_BLOB_TAG = b"\x02"        # self-describing blob prefix (XMSS uses b"\x01")


# --- public digest → leaf indices ---------------------------------------------

def _msg_digest(msg: bytes) -> bytes:
    return shake(b"SLH-DIG", msg, outlen=32)


def _fors_indices(dig: bytes):
    """k nibbles (4 bits each) from the first k/2 bytes."""
    return [dig[i // 2] >> (4 * (i % 2)) & 0xF for i in range(FORS_TREES)]


def _top_leaf_index(dig: bytes) -> int:
    return b2i(dig[4:12]) % (1 << TOP_HEIGHT)


# --- FORS ----------------------------------------------------------------------

def _fors_leaf_prf(sk: bytes, tree: int, idx: int) -> bytes:
    return shake(b"FORS-LEAF-PRF", sk, i2b(tree, 4), i2b(idx, 4), outlen=32)


def _fors_tree(sk: bytes, tree: int) -> MerkleTree:
    leaves = [_fors_leaf_prf(sk, tree, i) for i in range(FORS_LEAVES)]
    return MerkleTree(leaves)


def _fors_pk(roots) -> bytes:
    return shake(b"FORS-PK", b"".join(roots), outlen=32)


def _fors_sign(sk: bytes, dig: bytes):
    """Reveal selected leaves + paths; returns (fors_sig, pk_fors)."""
    idxs = _fors_indices(dig)
    out, roots = [], []
    for j, idx in enumerate(idxs):
        tree = _fors_tree(sk, j)
        out.append([_fors_leaf_prf(sk, j, idx), tree.path(idx)])
        roots.append(tree.root)
    return out, _fors_pk(roots)


def _fors_recover(fors, dig) -> bytes | None:
    """Rebuild the FORS pk from revealed leaves + paths; None on failure."""
    try:
        idxs = _fors_indices(dig)
        if len(fors) != FORS_TREES:
            return None
        roots = []
        for j, entry in enumerate(fors):
            leaf, path = entry[0], entry[1]
            if len(path) != FORS_HEIGHT or not isinstance(leaf, bytes) \
                    or len(leaf) != 32:
                return None
            r = leaf
            pos = idxs[j]
            for sib in path:
                if pos % 2 == 1:
                    r = shake(b"MERKLE-NODE", sib, r, outlen=32)
                    pos >>= 1
                else:
                    r = shake(b"MERKLE-NODE", r, sib, outlen=32)
                    pos >>= 1
            if pos != 0:            # index must land inside the tree
                return None
            roots.append(r)
        return _fors_pk(roots)
    except Exception:
        return None


# --- keypair --------------------------------------------------------------------

_KEY_CACHE = {}            # seed -> SLHKeyPair (deterministic from seed)


class SLHKeyPair:
    """Stateless hash-based keypair.  .pub / .sign(msg) — the same surface
    as SigKeyPair, but sign() reads no counter and mutates nothing.

    Construction builds 2^TOP_HEIGHT WOTS+ pks (~3 s in pure Python); the
    result is fully deterministic from the seed, so keys are memoized per
    seed (identical seeds MUST yield identical keys for that to be sound —
    which is exactly the case: every component is a hash of the seed)."""

    def __init__(self, seed: bytes | None = None):
        self.seed = seed or os.urandom(32)
        cached = _KEY_CACHE.get(self.seed)
        if cached is not None:
            # reuse the built tree; sign() is stateless so sharing is safe
            self.tree = cached
            return
        leaf_pks = [wots_pk_leaf(self.seed, i) for i in range(1 << TOP_HEIGHT)]
        self.tree = MerkleTree(leaf_pks)
        _KEY_CACHE[self.seed] = self.tree

    @property
    def pub(self) -> bytes:
        return self.tree.root

    def sign(self, msg: bytes) -> dict:
        dig = _msg_digest(msg)
        fors, pk_fors = _fors_sign(self.seed, dig)
        leaf = _top_leaf_index(dig)
        wots = wots_sign(pk_fors, self.seed, leaf)
        auth = self.tree.path(leaf)
        return {"fors": fors, "top_leaf": leaf, "wots": wots, "auth": auth}


def verify(pub: bytes, msg: bytes, sig: dict) -> bool:
    """Verify a signature against the top root — public data only."""
    try:
        dig = _msg_digest(msg)
        pk_fors = _fors_recover(sig["fors"], dig)
        if pk_fors is None:
            return False
        leaf = sig["top_leaf"]
        if not (0 <= leaf < 1 << TOP_HEIGHT):
            return False
        if len(sig["wots"]) != LEN or len(sig["auth"]) != TOP_HEIGHT:
            return False
        top_leaf_pk = wots_pk_from_sig(sig["wots"], pk_fors, leaf)
        return merkle_verify(top_leaf_pk, leaf, sig["auth"], pub)
    except Exception:
        return False


# --- self-describing blobs -------------------------------------------------------

def sig_to_blob(sig: dict) -> bytes:
    flat_fors = [[leaf, b"".join(path)] for leaf, path in sig["fors"]]
    return _BLOB_TAG + encode([
        sig["top_leaf"],
        flat_fors,
        b"".join(sig["wots"]),
        b"".join(sig["auth"]),
    ])


def blob_to_sig(blob: bytes) -> dict:
    from .hashing import decode
    if not blob.startswith(_BLOB_TAG):
        raise ValueError("not an SLH-lite blob")
    leaf, flat_fors, wots_bytes, auth_bytes = decode(blob[len(_BLOB_TAG):])
    if not isinstance(leaf, int) or not isinstance(flat_fors, list) \
            or not isinstance(wots_bytes, bytes) or not isinstance(auth_bytes, bytes):
        raise ValueError("bad SLH-lite blob")
    if len(wots_bytes) != LEN * 32:
        raise ValueError("bad WOTS part")
    fors = []
    for f in flat_fors:
        if len(f) != 2 or not isinstance(f[0], bytes) \
                or not isinstance(f[1], bytes) or len(f[1]) != FORS_HEIGHT * 32:
            raise ValueError("bad FORS part")
        path = [f[1][i * 32:(i + 1) * 32] for i in range(FORS_HEIGHT)]
        fors.append([f[0], path])
    auth = [auth_bytes[i * 32:(i + 1) * 32] for i in range(TOP_HEIGHT)]
    return {
        "top_leaf": leaf,
        "fors": fors,
        "wots": [wots_bytes[i * 32:(i + 1) * 32] for i in range(LEN)],
        "auth": auth,
    }


def verify_blob(pub: bytes, msg: bytes, blob: bytes) -> bool:
    try:
        sig = blob_to_sig(blob)
        return verify(pub, msg, sig)
    except Exception:
        return False
