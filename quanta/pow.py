"""Proof-of-work for Quanta's demo chain (v0.11).

Educational, Bitcoin-shaped, honest about what it is and is not:

  IS    a real work requirement on every block header — the hash of
        (prev · height · timestamp · miner · txids · nonce) must have
        ≥ `difficulty` leading zero bits under the ACTIVE hash backend
        (SHAKE256 by default, BLAKE3 via QUANTA_HASH=blake3 — the
        Alephium PoW family).  A miner runs a nonce search; any
        verifier checks one hash.  Difficulty retargets on a fixed
        window to hold a target block time.  Block rewards follow a
        halving schedule (bounded: 50 → halving every 100 blocks →
        10,000 total mineable QUA; the 21M genesis supply is a
        documented pre-mine), and each block's collected fees are paid
        to its miner.

  IS NOT a consensus protocol.  There is no fork choice, no reorg, no
        block relay between nodes, and no timestamping authority — the
        demo chain appends one linear history (DESIGN.md §27).  Real
        consensus stays a mainnet-gate item (§24) on purpose.

Only public data is hashed (the header contains no secrets), so none
of this code touches secret-dependent timing (§9.7 triage).
"""
from __future__ import annotations

import math
import time

from .hashing import shake, i2b

# --- policy knobs (demo-scale, documented in DESIGN.md §27) ----------
DEFAULT_DIFFICULTY = 1        # leading zero bits at chain start
RETARGET_EVERY = 16           # blocks per retarget window
TARGET_BLOCK_SECS = 2.0       # what the retargeter aims for
MIN_DIFFICULTY = 1
MAX_DIFFICULTY = 20           # 2^20 ≈ 1M hashes/block — pure-Python ceiling
RETARGET_STEP = 2             # max ±bits moved in one window
HALVING_BLOCKS = 100          # subsidy halves every 100 blocks
BASE_SUBSIDY = 50             # initial block reward, transparent QUA


def pow_hash(prev: bytes, height: int, ts: int, miner: bytes,
             txids, nonce: int) -> bytes:
    """Block-header hash under the active backend (hash-agility:
    blocks mined under one backend do not verify under another)."""
    return shake(b"POW", prev, i2b(height), i2b(ts), miner,
                 b"".join(txids), i2b(nonce), outlen=32)


def leading_zero_bits(h: bytes) -> int:
    n = 0
    for byte in h:
        if byte == 0:
            n += 8
            continue
        bit = 0x80
        while bit and not (byte & bit):
            n += 1
            bit >>= 1
        break
    return n


def meets(h: bytes, difficulty: int) -> bool:
    return leading_zero_bits(h) >= difficulty


def mine(prev: bytes, height: int, ts: int, miner: bytes, txids,
         difficulty: int, start_nonce: int = 0,
         deadline: float | None = None):
    """Search nonces until the header hash meets `difficulty`.

    Returns (nonce, digest, tries).  Deterministic for fixed inputs
    and start_nonce (a KAT pins this)."""
    nonce = start_nonce
    tries = 0
    while True:
        h = pow_hash(prev, height, ts, miner, txids, nonce)
        tries += 1
        if meets(h, difficulty):
            return nonce, h, tries
        if deadline is not None and (tries & 0xFFFF) == 0 \
                and time.time() > deadline:
            raise TimeoutError("mining deadline passed")
        nonce += 1


def next_difficulty(blocks, target_secs: float = TARGET_BLOCK_SECS,
                   window: int = RETARGET_EVERY) -> int:
    """Retarget over the last `window` blocks: work is exponential in
    difficulty-bits, so the correction is the log2 of the speed error,
    clamped to ±RETARGET_STEP per window and [MIN, MAX] overall.

    A simplified Bitcoin EMA stand-in (documented §27): no
    exponential moving average, no bounded-drift rule."""
    if len(blocks) < window:
        return blocks[-1]["difficulty"] if blocks else DEFAULT_DIFFICULTY
    tail = blocks[-window:]
    cur = tail[0]["difficulty"]
    actual = max(tail[-1]["ts"] - tail[0]["ts"], 1)
    want = max(int(target_secs * window), 1)
    factor = want / actual                       # >1 = too fast → harder
    delta = int(round(math.log2(factor)))
    delta = max(-RETARGET_STEP, min(RETARGET_STEP, delta))
    return max(MIN_DIFFICULTY, min(MAX_DIFFICULTY, cur + delta))


def subsidy(height: int) -> int:
    """Halving schedule.  The ideal geometric series sums to 10,000,
    but integer flooring keeps only 9,700 — that IS the cap (test-
    pinned): 50→25→12→6→3→1 per 100-block window, then zero."""
    return max(BASE_SUBSIDY >> (height // HALVING_BLOCKS), 0)


MAX_MINEABLE = 9_700   # sum of the floored series (see subsidy) — the cap


def chain_work(blocks) -> int:
    """Cumulative work, Σ 2^difficulty — the quantity a real fork
    choice would compare.  Tracked here for education only; the demo
    chain does not implement fork choice (§27 honest list)."""
    return sum(1 << b["difficulty"] for b in blocks)
