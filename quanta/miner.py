"""Quanta demo miner — `python3 -m quanta.miner` (v0.11).

A one-command, dependency-free taste of mining the demo chain: creates a
fresh chain, earns coinbase (subsidy + fees) by doing real proof-of-
work, converts rewards into confidential notes, and prints live stats
(hashes, hashrate, difficulty, retargets).  Difficulty retargets toward
the target block time as blocks arrive, so a fast miner sees difficulty
rise mid-run — the honest Bitcoin-shaped feedback loop, demo scale.

Educational prototype.  No network, no other nodes, no real value:
nothing here is a consensus protocol (DESIGN.md §27 honest list).
"""
from __future__ import annotations

import argparse
import time

from .chain import Ledger
from .wallet import Wallet
from . import pow as POW

LINE = "=" * 74


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(
        prog="python3 -m quanta.miner",
        description="mine the Quanta demo chain (educational PoW)")
    ap.add_argument("--blocks", type=int, default=20,
                    help="how many blocks to mine (default 20)")
    ap.add_argument("--difficulty", type=int, default=POW.DEFAULT_DIFFICULTY,
                    help="starting difficulty in leading zero bits")
    ap.add_argument("--target-secs", type=float,
                    default=POW.TARGET_BLOCK_SECS,
                    help="retarget aims for this block time")
    ap.add_argument("--seed", default=b"quanta-miner-demo-01",
                    help="miner key seed (demo determinism)")
    args = ap.parse_args(argv)

    miner = Wallet("miner", seed=args.seed)
    founder = Wallet("founder", seed=b"quanta-miner-genesis")
    ledger = Ledger(founder.sig.pub, 21_000_000,
                    target_block_secs=args.target_secs,
                    difficulty=args.difficulty)
    for w in (miner, founder):
        ledger.subscribe(w)

    print(LINE)
    print("  Quanta demo miner — proof-of-work on the demo chain")
    print(LINE)
    print(f"  starting difficulty : {args.difficulty} leading zero bits "
          f"(2^{args.difficulty} hashes per block expected)")
    print(f"  retarget           : every {POW.RETARGET_EVERY} blocks, "
          f"target {args.target_secs:g}s/block")
    print(f"  subsidy            : {POW.BASE_SUBSIDY} QUA, halving every "
          f"{POW.HALVING_BLOCKS} blocks (lifetime cap "
          f"{POW.MAX_MINEABLE:,} QUA; the 21M genesis is a pre-mine)")
    print(f"  miner account      : {miner.sig.pub.hex()[:24]}…  (XMSS)")
    print("  hash backend       : the active one — QUANTA_HASH=blake3 "
          "switches the PoW family too (Alephium's)")

    hashes_total = 0
    t0 = time.time()
    for i in range(args.blocks):
        # give the chain some real work to carry: every 3rd block, the
        # miner converts freshly-earned coinbase into a confidential note
        if i % 3 == 2 and ledger.balances.get(miner.sig.pub, 0) >= 10:
            miner.mint(ledger, [(miner.address(), 10)])

        t_block = time.time()
        b = ledger.mine_block(miner.sig.pub)
        dt = time.time() - t_block
        hashes_total += b["tries"]
        bal = ledger.balances.get(miner.sig.pub, 0)
        prev_diff = ledger.blocks[i - 1]["difficulty"] if i else None
        retag = ""
        if b["difficulty"] != (prev_diff if prev_diff else args.difficulty):
            retag = (f"   ↻ retarget {prev_diff if prev_diff else args.difficulty}"
                     f" → {b['difficulty']}")
        print(f"  block {b['height']:>3} | diff {b['difficulty']:>2} | "
              f"{b['tries']:>7,} hashes | {dt:5.2f}s | "
              f"{b['tries'] / max(dt, 1e-9):>8,.0f} h/s | "
              f"reward {POW.subsidy(b['height']):>3} | "
              f"balance {bal:>6,} QUA{retag}")

    elapsed = time.time() - t0
    print(LINE)
    print(f"  mined              : {args.blocks} blocks in {elapsed:.1f}s "
          f"({hashes_total:,} hashes, "
          f"{hashes_total / max(elapsed, 1e-9):,.0f} h/s average)")
    print(f"  difficulty now     : {ledger.blocks[-1]['difficulty']} bits "
          f"(work {POW.chain_work(ledger.blocks):,})")
    print(f"  coinbase earned    : {ledger.mined_total:,} QUA "
          f"(lifetime cap {POW.MAX_MINEABLE:,})")
    print(f"  confidential notes : {miner.balance()} QUA "
          f"(coinbase → notes: the PoW→privacy pipeline)")
    print(LINE)
    print("  Educational prototype — toy parameters, no network, no")
    print("  consensus, no real value.  Do not secure value with this.")
    print("  Next: python3 demo5.py — the full PoW demo with attacks.")


if __name__ == "__main__":
    main()
