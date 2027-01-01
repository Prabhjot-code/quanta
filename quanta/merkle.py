"""Binary Merkle trees over SHAKE256 (for XMSS public keys and beyond)."""
from __future__ import annotations

from .hashing import shake


def node_hash(left: bytes, right: bytes) -> bytes:
    return shake(b"MERKLE-NODE", left, right, outlen=32)


class MerkleTree:
    def __init__(self, leaves):
        n = len(leaves)
        if n == 0 or n & (n - 1):
            raise ValueError("leaf count must be a power of two")
        self.height = n.bit_length() - 1
        self.levels = [list(leaves)]
        for k in range(self.height):
            prev = self.levels[k]
            self.levels.append(
                [node_hash(prev[i], prev[i + 1]) for i in range(0, len(prev), 2)]
            )

    @property
    def root(self) -> bytes:
        return self.levels[-1][0]

    def path(self, index: int):
        """Authentication path (siblings) for leaf `index`."""
        p = []
        idx = index
        for k in range(self.height):
            level = self.levels[k]
            sib = idx ^ 1
            p.append(level[sib])
            idx >>= 1
        return p


def merkle_verify(leaf_hash: bytes, index: int, path, root: bytes) -> bool:
    cur = leaf_hash
    idx = index
    for sib in path:
        if idx & 1:
            cur = node_hash(sib, cur)
        else:
            cur = node_hash(cur, sib)
        idx >>= 1
    return cur == root
