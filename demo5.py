#!/usr/bin/env python3
"""Quanta v0.11 PoW demo: mining, retargeting, coinbase, and attacks.

Runs the proof-of-work side of the demo chain on one node:
  genesis → miner earns coinbase by real work → fees flow to the miner
  → difficulty retargets live (fast mining → harder) → the PoW→privacy
  pipeline (coinbase → confidential notes) → attack attempts (no-work
  block, wrong prev, txid tamper, replay — all rejected) → chain view.

Run:  python3 demo5.py
"""
import time

from quanta.hashing import shake, encode
from quanta import pow as POW
from quanta import tx as TX
from quanta.chain import Ledger
from quanta.wallet import Wallet

LINE = "=" * 78


def banner(title):
    print(f"\n{LINE}\n  {title}\n{LINE}")


def craft(ledger, txs, ts, miner, difficulty=None, prev=None):
    """Build a fully-mined candidate block WITHOUT appending."""
    prev = (ledger.blocks[-1]["hash"] if ledger.blocks else b"\x00" * 32) \
        if prev is None else prev
    txids = [shake(b"TX-ID", encode(TX.core(t)), outlen=8) for t in txs]
    diff = difficulty if difficulty is not None else ledger._expected_difficulty()
    nonce, digest, tries = POW.mine(prev, len(ledger.blocks) + 1, ts,
                                    miner, txids, diff)
    return {"height": len(ledger.blocks) + 1, "prev": prev, "txs": txs,
            "txids": txids, "miner": miner, "ts": ts, "nonce": nonce,
            "difficulty": diff, "tries": tries, "hash": digest}


def main():
    print("Quanta — proof-of-work on the demo chain (v0.11 demo)")

    # ---------------------------------------------------------------- genesis
    banner("0 · GENESIS — one chain, one miner, real work")
    founder = Wallet("founder", seed=b"demo5-founder-01")
    miner = Wallet("miner", seed=b"demo5-miner-02")
    alice = Wallet("alice", seed=b"demo5-alice-03")
    ledger = Ledger(founder.sig.pub, 21_000_000, difficulty=8)
    for w in (founder, miner, alice):
        ledger.subscribe(w)
    print("  work target        8 leading zero bits in the block-header hash")
    print("                     (SHAKE256; QUANTA_HASH=blake3 switches the")
    print("                     PoW family — Alephium's)")
    print(f"  subsidy            {POW.BASE_SUBSIDY} QUA halving every "
          f"{POW.HALVING_BLOCKS} blocks; lifetime cap "
          f"{POW.MAX_MINEABLE:,} (21M genesis = pre-mine, honest)")

    # ---------------------------------------------------------------- mine
    banner("1 · MINE — coinbase is earned, not signed")
    t0 = time.time()
    b1 = ledger.mine_block(miner.sig.pub)
    print(f"  block 1            {b1['tries']:,} nonces tried, "
          f"hash {b1['hash'].hex()[:16]}… ({b1['difficulty']} zero bits)")
    print(f"  verification      one hash: any verifier checks the header")
    print(f"                     in O(1) — no signature, no trust")
    print(f"  coinbase          +{POW.subsidy(1)} QUA → miner's transparent"
          f" account (now {ledger.balances[miner.sig.pub]})")

    # ---------------------------------------------------------------- fees
    banner("2 · FEES — the block's fees are paid to its miner")
    founder.mint(ledger, [(alice.address(), 40), (alice.address(), 30)])
    alice.send_private(ledger, miner.address(), 10, fee=2)
    print("  alice spends 10 confidentially (fee 2, amounts hidden)")
    b2 = ledger.mine_block(miner.sig.pub)
    print(f"  block 2 reward    {POW.subsidy(2)} subsidy + 2 fees "
          f"(swept into coinbase) → miner balance "
          f"{ledger.balances[miner.sig.pub]} QUA")

    # ---------------------------------------------------------------- retarget
    banner("3 · RETARGET — mining faster than target makes it harder")
    print("  mining 16 more blocks instantly…")
    for i in range(16):
        ledger.mine_block(miner.sig.pub)
    d = ledger.blocks[-1]["difficulty"]
    print(f"  difficulty now     {ledger.blocks[0]['difficulty']} → {d} bits "
          f"(2^{d} hashes/block — the feedback loop Bitcoin uses)")
    print(f"  chain work         {POW.chain_work(ledger.blocks):,} "
          f"(what a fork choice would compare — not implemented, §27)")

    # ---------------------------------------------------------------- privacy
    banner("4 · THE PIPELINE — coinbase → confidential notes")
    n0 = miner.balance()
    miner.mint(ledger, [(miner.address(), 20)])
    ledger.mine_block(miner.sig.pub)
    print(f"  miner mints 20    transparent coinbase → confidential note "
          f"(range proof, no amount on chain)")
    print(f"  private balance   {n0} → {miner.balance()} QUA — PoW pays,"
          " privacy keeps")

    # ---------------------------------------------------------------- attacks
    banner("5 · ATTACK ATTEMPTS — all rejected by header validation")
    now = int(time.time())
    small = Ledger(founder.sig.pub, 100, difficulty=10)
    small.subscribe(founder)
    founder.mint(small, [(alice.address(), 30)])
    pending = list(small.pending)

    print("  (a) no-work block: tamper the nonce (hash breaks)")
    bad = craft(small, pending, now, miner.sig.pub)
    h = POW.pow_hash(bad["prev"], bad["height"], bad["ts"], bad["miner"],
                     bad["txids"], bad["nonce"] + 1)
    while POW.meets(h, 10):
        bad["nonce"] += 1
        h = POW.pow_hash(bad["prev"], bad["height"], bad["ts"],
                         bad["miner"], bad["txids"], bad["nonce"] + 1)
    bad["nonce"] += 1
    try:
        small.receive_block(bad)
        raise AssertionError("accepted?!")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    print("  (b) wrong prev: mine a block off a fake parent")
    bad2 = craft(small, pending, now, miner.sig.pub, prev=b"\x01" * 32)
    try:
        small.receive_block(bad2)
        raise AssertionError("accepted?!")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    print("  (c) txid tamper: claim transactions the block doesn't carry")
    bad3 = craft(small, pending, now, miner.sig.pub)
    bad3["txs"] = []
    try:
        small.receive_block(bad3)
        raise AssertionError("accepted?!")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    print("  (d) replay: submit a valid block twice")
    good = craft(small, pending, now, miner.sig.pub)
    small.receive_block(good)
    try:
        small.receive_block(dict(good))
        raise AssertionError("accepted?!")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    print("  (e) difficulty lie: declare 6 bits of work, expected 10")
    bad4 = craft(small, [], now, miner.sig.pub, difficulty=6)
    try:
        small.receive_block(bad4)
        raise AssertionError("accepted?!")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    # ---------------------------------------------------------------- close
    ledger.mine_block(miner.sig.pub)
    banner("6 · STATE — after mining and attacks")
    print(f"  main chain         {len(ledger.blocks)} blocks · difficulty "
          f"{ledger.blocks[-1]['difficulty']} · work "
          f"{POW.chain_work(ledger.blocks):,}")
    print(f"  miner earned       {ledger.mined_total:,} QUA coinbase "
          f"(cap {POW.MAX_MINEABLE:,}) · fees swept every block")
    print(f"  honest gap         no fork choice, no reorg, no relay — this")
    print("                     is a single-chain demo, NOT a consensus")
    print("                     protocol (DESIGN.md §27).  Real consensus")
    print("                     is a mainnet-gate item (§24), on purpose.")
    print("\n  Educational prototype — do not secure value with this code.")


if __name__ == "__main__":
    main()
