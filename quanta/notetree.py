"""Incremental note-commitment tree (Zcash/Sapling-style, fixed depth).

The L2 note pool is an append-only Merkle tree: each note commitment appends
a leaf; the tree root is anchored into every certificate, and a witness
(sibling path) against an anchored root is what a user presents to *exit*
from the aggregation tier to the settlement layer — the censorship /
misbehavior escape hatch.  Hash-only, therefore post-quantum by
construction.  (Production: persistent fixed-depth tree with cached
subtree witnesses or an MMR — identical semantics, O(log n) updates.)

This implementation keeps all leaves and folds on demand: O(n) per root,
O(n) per witness — plenty for a demo, obviously correct by inspection.
"""
from __future__ import annotations

from .hashing import shake

DEPTH = 16                     # capacity 2^16 notes (demo-sized)

# EMPTY[h] = hash of an empty subtree spanning 2^h leaf slots
EMPTY = [shake(b"NOTE-TREE-EMPTY", b"", outlen=32)]
for _h in range(DEPTH + 4):
    prev = EMPTY[-1]
    EMPTY.append(shake(b"NOTE-TREE", prev, prev, outlen=32))


def node(a: bytes, b: bytes) -> bytes:
    return shake(b"NOTE-TREE", a, b, outlen=32)


def empty_root(depth: int = DEPTH) -> bytes:
    return EMPTY[depth]


def leaf_of(cm_encoded: bytes) -> bytes:
    return shake(b"NOTE-LEAF", cm_encoded, outlen=32)


def _fold(level) -> list:
    """Fold one level (list of node hashes) into parent-level hashes."""
    return [node(level[i], level[i + 1]) for i in range(0, len(level), 2)]


class NoteTree:
    def __init__(self, depth: int = DEPTH):
        self.depth = depth
        self.leaves = []

    def __len__(self):
        return len(self.leaves)

    def append(self, leaf_hash: bytes) -> int:
        if len(self.leaves) >= 1 << self.depth:
            raise ValueError("note tree full")
        self.leaves.append(leaf_hash)
        return len(self.leaves) - 1

    def root(self) -> bytes:
        """Root of the left-complete tree folded up to the fixed depth."""
        if not self.leaves:
            return EMPTY[self.depth]
        level = list(self.leaves)
        for h in range(self.depth):
            if len(level) % 2 == 1:
                level.append(EMPTY[h])
            level = _fold(level)
        return level[0]

    def _subtree(self, base: int, width: int) -> bytes:
        """Hash of the complete subtree over leaves[base : base+width]."""
        level = self.leaves[base : base + width]
        h = 0
        while len(level) > 1:
            level = _fold(level)
            h += 1
        return level[0]

    def _partial(self, base: int, height: int) -> bytes:
        """Hash of the right-edge subtree at `base`, folded to `height`."""
        level = list(self.leaves[base:])
        for h in range(height):
            if len(level) % 2 == 1:
                level.append(EMPTY[h])
            level = _fold(level)
        return level[0]

    def witness(self, index: int):
        """Sibling hashes from leaf `index` up to (excluding) the root."""
        if not (0 <= index < len(self.leaves)):
            raise ValueError("index out of range")
        path = []
        for h in range(self.depth):
            pos = index >> h
            sib_pos = pos ^ 1
            base = sib_pos << h
            if base >= len(self.leaves):
                path.append(EMPTY[h])            # sibling subtree entirely absent
            elif base + (1 << h) <= len(self.leaves):
                path.append(self._subtree(base, 1 << h))   # complete sibling
            else:
                path.append(self._partial(base, h))         # right-edge partial
        return path


def verify_witness(leaf_hash: bytes, index: int, path, root: bytes,
                   depth: int = DEPTH) -> bool:
    if len(path) != depth:
        return False
    cur = leaf_hash
    pos = index
    for sib in path:
        if pos % 2 == 1:
            cur = node(sib, cur)
        else:
            cur = node(cur, sib)
        pos >>= 1
    return cur == root
