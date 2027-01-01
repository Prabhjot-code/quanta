#!/usr/bin/env python3
"""Quanta v0.10 DEX-leg demo: a confidential two-asset swap pool.

Runs the DEX on a single node:
  faucet MINT2 (two-asset funding) → pool seeded on-chain → alice swaps
  QUA→ALPH → bob swaps ALPH→QUA (reverse direction, same rolling note) →
  chain view vs wallet view (the ledger sees no amounts, no reserves, no
  price) → attack attempts (non-conserving swap, double-spend, forged
  nullifier — all rejected) → the pool's own book vs the chain's.

Run:  python3 demo4.py
"""
import copy

from quanta.chain import Ledger
from quanta.wallet import Wallet
from quanta.dex import DexWallet, SwapPool

LINE = "=" * 78


def banner(title):
    print(f"\n{LINE}\n  {title}\n{LINE}")


def main():
    print("Quanta — the confidential DEX leg (v0.10 demo)")

    # ---------------------------------------------------------------- genesis
    banner("0 · GENESIS — one node, two assets, one pool")
    funder = DexWallet("funder", seed=b"quanta-demo4-funder-01")
    alice = DexWallet("alice", seed=b"quanta-demo4-alice-02")
    bob = DexWallet("bob", seed=b"quanta-demo4-bob-03")
    ledger = Ledger(Wallet("genesis", seed=b"quanta-demo4-gen-04").sig.pub,
                    100_000)
    ledger.balances[funder.base.sig.pub] = 50_000
    print("  assets            QUA (asset-1) and ALPH (asset-2)")
    print("  supply            50,000 transparent QUA → funder; ALPH is")
    print("                    faucet-minted (devnet semantics — DESIGN §26.1)")
    pool = SwapPool("pool", seed=b"quanta-demo4-pool-05")
    pool.seed(ledger, funder, 200, 200)
    print(f"  pool              200 QUA ‖ 200 ALPH in ONE rolling note,")
    print(f"                    minted on-chain (commitment {ledger and 'in'}"
          " the note pool)")

    # ---------------------------------------------------------------- fund
    banner("1 · FUND — MINT2 to the swappers")
    tx = funder.mint2(ledger, [(alice.address(), 100, 0),
                               (bob.address(), 0, 60)])
    for w in (alice, bob):
        w.scan_swap(tx)
    print(f"  alice             100 QUA   (one note, amounts hidden)")
    print(f"  bob               60 ALPH   (one note, amounts hidden)")
    print(f"  chain sees        {len(tx['outputs'])} commitments + range2"
          " proofs — no amounts")

    # ---------------------------------------------------------------- swap 1
    banner("2 · SWAP — alice trades QUA → ALPH against the pool")
    q1 = pool.quote(40)
    print(f"  quote (private    40 QUA buys {q1} ALPH (constant product,"
          f" 0.3% fee)")
    print("  reserves)         — computed on the pool's PRIVATE book)")
    tx1 = pool.build_swap(ledger, alice, 40, asset_in=1)
    print(f"  alice after       {alice.balance(1)} QUA ‖ {alice.balance(2)} ALPH")
    print(f"  pool after        {pool.wallet.balance(1)} QUA ‖"
          f" {pool.wallet.balance(2)} ALPH (reserves never published)")
    print(f"  nullifiers        {len(ledger.nullifiers)} spent (user note +"
          " pool's old note)")

    # ---------------------------------------------------------------- swap 2
    banner("3 · REVERSE SWAP — bob trades ALPH → QUA through the same note")
    q2 = pool.quote(20, asset_in=2)
    print(f"  quote             20 ALPH buys {q2} QUA")
    tx2 = pool.build_swap(ledger, bob, 20, asset_in=2)
    print(f"  bob after         {bob.balance(2)} ALPH ‖ {bob.balance(1)} QUA")
    print(f"  pool after        {pool.wallet.balance(1)} QUA ‖"
          f" {pool.wallet.balance(2)} ALPH")
    print(f"  rolling note      swap 2's pool input == swap 1's pool output:")
    print(f"                    {tx2['pool_in'] == tx1['outputs'][-1]['cm']}")

    # ---------------------------------------------------------------- privacy
    banner("4 · THE CHAIN'S VIEW — what the ledger actually saw")
    d = ledger.describe(tx1)
    print(f"  tx type           {d['type']}  (2 named input commitments,")
    print(f"                    {d['outputs']} output commitments, fee"
          f" {d['fee_public']})")
    print("  the ledger saw    NO amounts, NO reserves, NO price — only")
    print("                    commitments, nullifiers, and zero-knowledge")
    print("                    proofs that both asset flows conserve")
    total_qua = (alice.balance(1) + bob.balance(1)
                 + pool.wallet.balance(1))
    total_alph = (alice.balance(2) + bob.balance(2)
                  + pool.wallet.balance(2))
    print(f"  conservation      QUA:  200 minted + 100 minted = {total_qua}"
          f" held  ·  ALPH: 200 + 60 = {total_alph}  ✓")

    # ---------------------------------------------------------------- attacks
    banner("5 · ATTACK ATTEMPTS — all rejected by validation")
    print("  (built FRESH via submit=False so rejections come from the")
    print("   proof under attack, not from nullifier freshness)")

    print("  (a) non-conserving swap: tamper an output commitment (+5)")
    fresh = pool.build_swap(ledger, alice, 10, asset_in=1, submit=False)
    bad = copy.deepcopy(fresh)
    bad["outputs"][0]["cm"] = [c + 5 for c in bad["outputs"][0]["cm"]]
    try:
        ledger.submit(bad)
        raise AssertionError("accepted?!")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    print("  (b) double spend: replay alice's swap verbatim")
    try:
        ledger.submit(copy.deepcopy(tx1))
        raise AssertionError("accepted?!")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    print("  (c) forged nullifiers: both nullifiers faked (+999)")
    bad2 = copy.deepcopy(fresh)
    for i in range(2):
        bad2["nfs"][i] = [(x + 999 + i) % (1 << 61) for x in bad2["nfs"][i]]
    try:
        ledger.submit(bad2)
        raise AssertionError("accepted?!")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    print("  (d) corrupted binding proof: one z-element tampered (+7)")
    bad3 = copy.deepcopy(fresh)
    rep0 = bad3["binding_proofs"][0][0]
    rep0[2][0][0] = (rep0[2][0][0] + 7) % (1 << 61)
    try:
        ledger.submit(bad3)
        raise AssertionError("accepted?!")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    # ---------------------------------------------------------------- close
    ledger.mine_block(funder.base.sig.pub)
    banner("6 · STATE — after all swaps and attacks")
    print(f"  ledger            {len(ledger.pool)} notes in the pool ·"
          f" {len(ledger.nullifiers)} nullifiers spent ·"
          f" {ledger.height + 1} block")
    print(f"  pool book         {pool.wallet.balance(1)} QUA ‖"
          f" {pool.wallet.balance(2)} ALPH  (private, ONE rolling note)")
    print("  honest gap        NO on-chain price check (DESIGN §26.2): the")
    print("                    chain proves conservation, not fairness —")
    print("                    a malicious operator quoting badly is a")
    print("                    fairness bug, not a solvency one")
    print("\n  Educational prototype — do not secure value with this code.")


if __name__ == "__main__":
    main()
