"""Sparse Merkle tree over the nullifier set: membership AND non-membership.

Why this exists (v0.5): the nullifier root was a hash chain — O(1)
updates, but *no proofs*.  Consequences were honest gaps: challenging a
fraudulent exit was operator-detected, and users could not verify a note's
freshness ("not yet spent on L2").  This SMT, keyed by H(nf), fixes both:

  * membership proofs     → ANY party holding L2 data can challenge a
                            fraudulent exit against the anchored root —
                            trustless, no operator cooperation needed;
  * non-membership proofs → users verify "my note is still unspent"
                            against the anchored root themselves.

Role split with the hash chain: the chain root stays the one L1 can fold
exit nullifiers into (absorption enforcement); this tree's root is anchored
via certificates and carries the proofs.  Depth 32 — index birthday
collisions need ~2^16 distinct nullifiers (far beyond demo scale; the
earlier depth-24 demo cap was raised in v0.9).
"""
from __future__ import annotations

from .hashing import shake, encode

SMT_DEPTH = 32


def _node(a: bytes, b: bytes) -> bytes:
    return shake(b"NF-SMT-NODE", a, b, outlen=32)


EMPTY_LEAF = shake(b"NF-SMT-EMPTY", outlen=32)
EMPTY = [EMPTY_LEAF]
for _ in range(SMT_DEPTH):
    EMPTY.append(_node(EMPTY[-1], EMPTY[-1]))


def _leaf(nf_enc: bytes) -> bytes:
    return shake(b"NF-SMT-LEAF", nf_enc, outlen=32)


def _index(nf_enc: bytes) -> int:
    raw = shake(b"NF-SMT-IDX", nf_enc, outlen=8)
    return int.from_bytes(raw, "little") % (1 << SMT_DEPTH)


class NullifierSet:
    """Append-only sparse Merkle tree over spent nullifiers."""

    def __init__(self, depth: int = SMT_DEPTH):
        self.depth = depth
        self.leaves = {}          # index -> leaf hash

    def add(self, nf) -> bool:
        """Insert a nullifier (vector form).  Returns True if new."""
        enc = encode(nf)
        idx = _index(enc)
        leaf = _leaf(enc)
        is_new = self.leaves.get(idx) != leaf
        self.leaves[idx] = leaf
        return is_new

    def contains(self, nf) -> bool:
        enc = encode(nf)
        return self.leaves.get(_index(enc)) == _leaf(enc)

    def _levels(self):
        """All tree levels bottom-up (default-empty positions omitted)."""
        level = dict(self.leaves)
        levels = [level]
        for h in range(self.depth):
            nxt = {}
            for pos, hsh in level.items():
                par = pos >> 1
                sib = level.get(pos ^ 1, EMPTY[h])
                nxt[par] = _node(hsh, sib) if pos % 2 == 0 \
                    else _node(sib, hsh)
            levels.append(nxt)
            level = nxt
        return levels

    def root(self) -> bytes:
        if not self.leaves:
            return EMPTY[self.depth]
        return self._levels()[-1][0]

    def _path(self, nf):
        enc = encode(nf)
        idx = _index(enc)
        if not self.leaves:
            return idx, [EMPTY[h] for h in range(self.depth)]
        levels = self._levels()
        path, pos = [], idx
        for h in range(self.depth):
            path.append(levels[h].get(pos ^ 1, EMPTY[h]))
            pos >>= 1
        return idx, path

    def membership_proof(self, nf):
        if not self.contains(nf):
            raise ValueError("nullifier not in set — cannot prove membership")
        return self._path(nf)

    def nonmembership_proof(self, nf):
        return self._path(nf)


def _fold(leaf: bytes, idx: int, path, depth: int = SMT_DEPTH) -> bytes:
    cur, pos = leaf, idx
    for sib in path:
        cur = _node(cur, sib) if pos % 2 == 0 else _node(sib, cur)
        pos >>= 1
    return cur


def verify_membership(nf, idx: int, path, root: bytes,
                      depth: int = SMT_DEPTH) -> bool:
    if len(path) != depth or not isinstance(root, bytes):
        return False
    return _fold(_leaf(encode(nf)), idx, path, depth) == root


def verify_nonmembership(nf, idx: int, path, root: bytes,
                         depth: int = SMT_DEPTH) -> bool:
    if len(path) != depth or not isinstance(root, bytes):
        return False
    return _fold(EMPTY_LEAF, idx, path, depth) == root
