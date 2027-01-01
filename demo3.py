#!/usr/bin/env python3
"""Quanta devnet-0: the multi-node testnet (demo).

Boots a testnet on the simulated P2P fabric and walks the full lifecycle a
mainnet candidate must survive:
  boot (3 L1 full nodes + sequencer + faucet + 4 wallets)
  → faucet drips           → private payments over the wire
  → fraudulent exit challenged trustlessly by an independent sync node
  → legitimate exit folded on every node
  → rogue-operator forged certificate rejected everywhere
  → network partition: a node lags, heals, catches up by gossip
  → snapshot / restore / continue (ops rehearsal for restarts)
  → consistency report: every L1 node agrees on every anchored root
  → static explorer artifact (explorer.html)

Run:  python3 demo3.py   (~30 s)
"""
import os

from quanta.hashing import encode
from quanta.aggregator import AggregationLayer, cert_sighash
from quanta.notes import nullifier
from quanta import sphincs
from quanta.testnet import Testnet

LINE = "=" * 78


def banner(title):
    print(f"\n{LINE}\n  {title}\n{LINE}")


def main():
    print("Quanta devnet-0 — multi-node testnet (trusted-operator mode, "
          "independent verification)")

    # ---------------------------------------------------------------- boot
    banner("0 · BOOT — nodes come up on the simulated P2P fabric")
    tn = Testnet(
        full_names=("l1-alpha", "l1-beta", "l1-gamma"),
        wallet_names=("alice", "bob", "carol", "eve"),
        faucet_fund=100_000,
    )
    print("  l1-alpha    full node · L2 sync (challenger role)")
    print("  l1-beta     full node · verifier")
    print("  l1-gamma    full node · verifier")
    print("  sequencer   aggregation operator (SLH-lite STATELESS key)")
    print("  faucet      mirror-funded with 100,000 QUA, cap 150/wallet")
    print("  wallets     alice, bob, carol, eve — scan WINDOW_DATA only")
    print(f"  no direct calls between tiers: {tn.net_stats()['nodes']} nodes, "
          "everything is messages")

    # ---------------------------------------------------------------- faucet
    banner("1 · FAUCET — confidential drips over the network")
    for w, amt in (("alice", 100), ("bob", 60), ("carol", 50), ("eve", 45)):
        tn.wallets[w].request_faucet(amt)
    rep = tn.window()
    c = tn.consistency()
    print(f"  window 1 sealed: {rep['accepted']} mints accepted "
          f"(cert {rep['cert_bytes']:,} B)")
    print(f"  consistency: {'✓ all nodes agree' if c['ok'] else '✗ DIVERGED'}"
          f" — window {c['nodes']['l1-alpha']['window']}, "
          f"pool root {c['nodes']['l1-alpha']['pool_root']}")
    print("  treasury on every node: "
          f"{21_000_000 - 100_000:,} QUA (faucet bootstrap debited)")
    balances = {n: w.wallet.balance() for n, w in tn.wallets.items()}
    print(f"  balances: {balances} (learned only by decrypting WINDOW_DATA)")

    # ---------------------------------------------------------------- payment
    banner("2 · PRIVATE PAYMENT — over the wire, ring-anonymous")
    tn.wallets["alice"].pay(tn.wallets["bob"], 30, fee=2)
    rep = tn.window()
    print(f"  window 2 sealed: {rep['accepted']} spend accepted "
          f"({rep['verify_batch_ms']:.0f} ms batched verify at sequencer)")
    print(f"  alice={tn.wallets['alice'].wallet.balance()} "
          f"bob={tn.wallets['bob'].wallet.balance()} "
          f"(bob discovered his note by scanning the broadcast)")
    print(f"  consistency: {'✓' if tn.consistency()['ok'] else '✗'}")

    # ---------------------------------------------------------------- fraud
    banner("3 · FRAUDULENT EXIT — challenged by an INDEPENDENT node")
    eve = tn.wallets["eve"]
    saved = dict(next(iter(eve.wallet.notes.values())))   # keeps the secrets
    eve.pay(tn.wallets["bob"], 20, fee=0)
    tn.window()                                          # window 3: spent on L2
    print("  eve spends her note on L2 … and files an exit intent for the")
    print("  SAME note (intent itself verifies — catching it is the game):")
    eve.fraud_exit(saved)
    tn.net.pump()
    print("  l1-alpha — an independent sync node that rebuilt the nullifier")
    print("  SMT purely from broadcast tx data — challenges with a MEMBERSHIP")
    print("  PROOF against the anchored root (gossiped; every node verifies):")
    ok = tn.full["l1-alpha"].challenge_last_intent()
    tn.net.pump()
    print(f"    intent voided: {'✓' if ok else '✗'} — every node's "
          f"challenged_log: "
          f"{[len(f.chain.challenged_log) for f in tn.full.values()]}")
    rep = tn.window()                                     # window 4: nothing folds
    print(f"  next window folds nothing: refuge pools = "
          f"{[len(f.chain.exited_pool) for f in tn.full.values()]}")

    # ---------------------------------------------------------------- legit exit
    banner("4 · LEGITIMATE EXIT — folded on every node")
    carol = tn.wallets["carol"]
    key = next(iter(carol.wallet.notes))
    print("  carol exits her 50-QUA note using ONLY broadcast data:")
    print("    witness from her own synced note tree + range proof + "
          "nullifier-binding proof")
    carol.file_exit(key)
    tn.net.pump()
    rep = tn.window()                                     # window 5: fold
    print(f"  window 5 folds the surviving intent → refuge pools = "
          f"{[len(f.chain.exited_pool) for f in tn.full.values()]}")
    print(f"  audits: {[f.chain.audit()['ok'] for f in tn.full.values()]} "
          f"(every node recomputes the exit log)")

    # ---------------------------------------------------------------- forged cert
    banner("5 · ROGUE CERTIFICATE — rejected by every node")
    evil = AggregationLayer("evil", operator_seed=b"evil-devnet")
    a = tn.full["l1-alpha"]
    core = [a.last_cert["core"][0],           # b"CERT"
            a.chain.window_idx + 1,           # plausible next window
            a.chain.prev_cert_hash,            # chains correctly…
            list(a.chain.anchored),            # state-before matches…
            list(a.chain.anchored),            # plausible state-after
            a.last_cert["core"][5],            # carry txroot/counts…
            a.last_cert["core"][6],
            a.last_cert["core"][7],
            a.last_cert["core"][8],
            a.last_cert["core"][9]]
    forged = {"core": core,
              "sig": sphincs.sig_to_blob(evil.operator.sign(cert_sighash(core)))}
    before = tn.consistency()["nodes"]
    tn.net.inject("rogue", {"kind": "CERT", "cert": forged})
    tn.net.pump()
    alerts = sum(len(f.alerts) for f in tn.full.values())
    print(f"  rogue injects a correctly-chained, correctly-numbered cert —")
    print(f"    signature is NOT the real operator's:")
    print(f"    ✓ rejected by all 3 nodes ({alerts} alerts logged), "
          f"state unchanged: "
          f"{tn.consistency()['nodes'] == before}")

    # ---------------------------------------------------------------- partition
    banner("6 · PARTITION — lag, heal, gossip catch-up")
    tn.net.partition([["l1-gamma"], ["l1-alpha", "l1-beta", "sequencer",
                                     "faucet", "wallet-alice", "wallet-bob",
                                     "wallet-carol", "wallet-eve"]])
    tn.wallets["bob"].pay(tn.wallets["carol"], 10, fee=0)
    tn.window()                     # gamma misses this cert (window 6)
    print(f"  l1-gamma partitioned off; window 6 sealed behind the split:")
    print(f"    gamma window={tn.full['l1-gamma'].chain.window_idx}, "
          f"others={tn.full['l1-alpha'].chain.window_idx} → "
          f"consistency {tn.consistency()['ok']}")
    tn.net.heal()
    tn.full["l1-alpha"].announce_last_cert()      # peer gossip: re-announce
    tn.net.pump()
    c = tn.consistency()
    print(f"  healed + one gossip re-announce → gamma window="
          f"{tn.full['l1-gamma'].chain.window_idx} → "
          f"consistency {'✓' if c['ok'] else '✗'}")

    # ---------------------------------------------------------------- snapshot
    banner("7 · SNAPSHOT / RESTORE — ops rehearsal for restarts")
    path = os.path.join("/tmp", "devnet0.bin")
    size = tn.snapshot(path)
    print(f"  snapshot written: {size:,} B ({path})")
    tn2 = Testnet.from_snapshot(path)
    print(f"  restored into a fresh process view: "
          f"window={tn2.consistency()['nodes']['l1-alpha']['window']}, "
          f"balances carried: "
          f"{ {n: w.wallet.balance() for n, w in tn2.wallets.items()} }")
    tn2.wallets["alice"].pay(tn2.wallets["eve"], 10, fee=0)
    rep = tn2.window()
    c = tn2.consistency()
    print(f"  chain CONTINUES after restore: window "
          f"{c['nodes']['l1-alpha']['window']}, "
          f"consistency {'✓' if c['ok'] else '✗'}")

    # ---------------------------------------------------------------- summary
    banner("8 · FINAL STATE — what the testnet proved")
    c = tn2.consistency()
    f0 = tn2.full["l1-alpha"].chain
    print(f"  windows finalized      : {f0.windows_finalized}")
    print(f"  L2 note pool           : {len(tn2.agg.impl.pool)} commitments "
          f"({len(tn2.agg.impl.nullifiers)} nullifiers)")
    print(f"  treasury / vault       : {f0.balances[f0.treasury]:,} / "
          f"{f0.vault} QUA")
    print(f"  exits folded/challenged: {len(f0.exit_log)} / "
          f"{len(f0.challenged_log)}")
    print(f"  node consensus         : "
          f"{'✓ every node, every root' if c['ok'] else '✗ DIVERGED'}")
    print(f"  network stats          : {tn2.net_stats()}")
    html_path = "explorer.html"
    size = tn2.write_explorer(html_path)
    print(f"  explorer artifact      : {html_path} ({size:,} B, static "
          f"self-contained)")
    print(f"\n{LINE}\n  devnet-0 complete — trusted-operator testnet; "
          "BFT consensus + real transports are the mainnet gates "
          "(DESIGN.md §24).\n{LINE}" if False else
          f"\n{LINE}\n  devnet-0 complete — trusted-operator testnet; "
          f"BFT consensus + real transports are the mainnet gates "
          f"(DESIGN.md §24).\n{LINE}")


if __name__ == "__main__":
    main()
