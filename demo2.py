#!/usr/bin/env python3
"""Quanta aggregation-tier demo: O(1) settlement despite PQ-heavy proofs.

Economy on two tiers:
  L2 aggregator  — queues private txs, verifies every sigma proof of a
                   window in ONE batched linear equation, applies state,
                   emits a single certificate
  L1 settlement   — verifies one operator signature + two roots per window,
                   independent of window size; anchors the L2 note-tree
                   root; hosts the exit hatch

Measured per window: sequential (naive-L1) verification cost vs batched
verification, certificate bytes vs full tx-data bytes, and settlement
finalize time as N grows.  Ends with exits to the L1 refuge pool and
attack rejections.

Run:  python3 demo2.py        (~60 s; proof generation dominates)
"""
import copy

from quanta.hashing import shake, encode
from quanta.lattice import commit, prove_range
from quanta.notes import nullifier
from quanta import sphincs
from quanta.aggregator import AggregationLayer
from quanta.settlement import SettlementChain, exit_aux
from quanta.chain import Ledger
from quanta.wallet import Wallet

LINE = "=" * 78


def banner(title):
    print(f"\n{LINE}\n  {title}\n{LINE}")


def main():
    print("Quanta — aggregation tier: N private transactions → 1 certificate")

    # ---------------------------------------------------------------- setup
    banner("0 · TWO-TIER SETUP")
    agg = AggregationLayer("sequencer", operator_seed=b"demo2-operator-01")
    founder = Wallet("founder", seed=b"demo2-founder-01")
    alice = Wallet("alice", seed=b"demo2-alice-02")
    bob = Wallet("bob", seed=b"demo2-bob-03")
    carol = Wallet("carol", seed=b"demo2-carol-04")
    dave = Wallet("dave", seed=b"demo2-dave-05")
    for w in (founder, alice, bob, carol, dave):
        agg.subscribe(w)
    settle = SettlementChain(agg.operator_pub, founder.sig.pub, 21_000_000)
    print(f"  operator key     {agg.operator_pub.hex()[:24]}…  (SLH-lite root — STATELESS)")
    print(f"  treasury         founder, 21,000,000 QUA transparent")
    print("  wallets submit to the L2 queue — nothing is verified at submit")

    # ------------------------------------------------- window 1: deposit+mint
    banner("1 · DEPOSIT + MINT WINDOW")
    msg = encode([b"DEPOSIT", founder.sig.pub, 6000, agg.window_idx])
    agg.deposit(founder.sig.pub, 6000, founder.sign_message(msg))
    print("  founder deposits 6,000 QUA (signed, mirrored on L2)")
    founder.mint(agg, [(alice.address(), 20)] * 130 +
                 [(bob.address(), 25)] * 2 +
                 [(carol.address(), 25)] * 3)
    print("  mints 135 confidential notes (alice 130×20, bob 2×25, carol 3×25)")
    rep = agg.seal_window()
    settle.finalize(rep["cert"])
    print(f"  window 1 sealed: {rep['accepted']} tx accepted, "
          f"{rep['cert_bytes']:,} B certificate")
    print(f"  L1 finalize: {settle.finalize_ms[-1]:.1f} ms "
          f"(one XMSS verify + root checks — O(1))")
    print(f"  alice={alice.balance()} bob={bob.balance()} carol={carol.balance()}")
    print(f"  note pool: {len(agg.pool)} commitments; tree root anchored on L1")

    # ------------------------------------------------- scaling windows
    banner("2 · SCALING WINDOWS — N private spends per window")
    print("  alice pays bob 18 QUA (fee 2) N times; each ring hides her input")
    print("  among 5 decoys from the pool.\n")
    print(f"  {'N':>4} {'naive-L1 verify':>16} {'batched verify':>15} "
          f"{'speedup':>8} {'L1 finalize':>12} {'amortized':>10}")
    print("  " + "-" * 74)
    naive_times, finalize_times = [], []
    for n in (5, 25, 100):
        for _ in range(n):
            alice.send_private(agg, bob.address(), 18, fee=2)
        rep = agg.seal_window()
        settle.finalize(rep["cert"])
        naive = rep["verify_seq_ms"] + rep["state_ms"]
        naive_times.append((n, naive))
        finalize_times.append((n, settle.finalize_ms[-1]))
        speedup = rep["verify_seq_ms"] / max(rep["verify_batch_ms"], 1e-9)
        print(f"  {n:>4} {naive:>13.0f} ms {rep['verify_batch_ms']:>12.1f} ms "
              f"{speedup:>7.1f}x {settle.finalize_ms[-1]:>9.1f} ms "
              f"{naive / settle.finalize_ms[-1]:>9.0f}x")
    print("  (naive-L1 = what every full node would pay synchronously without")
    print("   the aggregation tier; L1 finalize is what it actually pays)")

    # ------------------------------------------------- data availability
    banner("3 · WHAT L1 STORES PER WINDOW")
    rep = agg.last_report
    print(f"  certificate only   : {rep['cert_bytes']:,} B  (O(1) — roots + sig)")
    print(f"  full tx data (DA)  : {rep['txdata_bytes']:,} B for {rep['accepted']} tx "
          f"({rep['txdata_bytes'] // max(rep['accepted'], 1):,} B/tx)")
    print("  proofs+payloads still need data availability (blob market);")
    print("  the certificate is the only thing every node must VERIFY")

    # ------------------------------------------------- exits
    banner("4 · EXIT HATCH — non-cooperative, with audit log")
    print("  Two-phase exits: intent → one-window challenge period → fold.")
    print("  Absorption is FORCED by the certificate chaining rule — the")
    print("  operator reads public L1 data and folds the same set, or its")
    print("  certificates are simply invalid. No cooperation anywhere.\n")
    from quanta.lattice import commit

    # (a) fraud first: carol spends a note on L2, then tries to exit it
    items = list(carol.notes.items())
    key_f, note_f = items[0]                  # she's about to spend this one
    saved_f = dict(note_f)                    # …keeping the secrets
    carol.send_private(agg, bob.address(), 18, fee=2)
    rep = agg.seal_window()
    settle.finalize(rep["cert"])
    # fraudulent intent for the ALREADY-SPENT note (kept secrets)
    cm_f = commit(saved_f["v"], saved_f["r"])
    idx_f, path_f = agg.witness(cm_f)          # commitment is still in pool
    aux_f = exit_aux(encode(cm_f), settle.window_idx)
    _, rp_f, nfp_f = carol.build_exit_proofs(saved_f, aux_f)
    settle.exit_note(saved_f, path_f, idx_f, rp_f, cm_f, nfp_f)  # accepted…
    # …but ANY watcher (not the operator) challenges with an SMT proof:
    nf_f = nullifier(saved_f["nf_seed"])
    sidx_f, spath_f = agg.nf_membership_proof(nf_f)
    voided = settle.challenge_exit_trustless(nf_f, sidx_f, spath_f)
    rep = agg.seal_window()
    settle.finalize(rep["cert"])               # …but nothing folds
    print(f"  fraud: spend on L2, then exit the same note → intent "
          f"challenged by ANY party via SMT membership proof "
          f"({'voided' if voided else 'NOT VOIDED'}), no refuge entry")

    # (b) legitimate exits: no operator cooperation anywhere
    print("  carol files exit intents for her two remaining 25-QUA notes:")
    for key in [k for k, n in carol.notes.items() if n["v"] == 25]:
        carol.file_exit(settle, agg, key)
        print(f"    intent: witness + range proof + nullifier-binding proof → pending")
    rep = agg.seal_window()
    settle.finalize(rep["cert"])               # L1 folds + admits to refuge
    folded = settle.exits_folded_at(settle.window_idx)
    print(f"  L1 folded {len(folded)} exit nullifiers into the anchored root")
    print(f"    → refuge pool: {len(settle.exited_pool)} notes")

    # (c) enforcement: the operator 'forgets' to absorb
    rep_bad = agg.seal_window()
    try:
        settle.finalize(rep_bad["cert"])
        print("  ✗ ACCEPTED WITHOUT ABSORPTION (BUG!)")
    except ValueError as e:
        print(f"  enforcement: certificate sealed WITHOUT absorbing exits")
        print(f"    → ✓ rejected by L1: {e}")
    agg.resync(settle.prev_cert_hash)
    agg.absorb_exits(folded)
    rep = agg.seal_window()
    settle.finalize(rep["cert"])
    print("  operator reads the public log, absorbs, re-seals → accepted")

    # (d) the exited notes cannot be re-spent on L2…
    carol.send_private(agg, bob.address(), 20, fee=5)   # queued
    rep = agg.seal_window()
    reasons = [r[1] for r in rep["rejected"]]
    print(f"  re-spend of an exited note on L2 → "
          f"{'✓ rejected: ' + reasons[0] if reasons else 'ACCEPTED (BUG!)'}")
    settle.finalize(rep["cert"])

    # (e) …but they work on L1, at full per-note verification
    refuge = Ledger(founder.sig.pub, 0)
    refuge.pool = dict(settle.exited_pool)
    refuge.subscribe(dave)
    carol.send_private(refuge, dave.address(), 20, fee=5)
    print(f"  carol spends an exited note on L1 refuge → dave={dave.balance()} QUA")

    # (f) audit: the whole chain recomputes from public logs
    arep = settle.audit()
    print(f"  audit log recompute: ok={arep['ok']} — {arep['windows']} windows, "
          f"{arep['exits']} exits folded, {arep['challenged']} challenged")
    last_cert = rep["cert"]

    # ------------------------------------------------- attacks
    banner("5 · ATTACK ATTEMPTS")
    print("  (a) replay: settle the same certificate twice")
    try:
        settle.finalize(last_cert)
        print("    ✗ ACCEPTED (BUG!)")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    print("  (b) forged certificate from a fake operator")
    from quanta.aggregator import cert_sighash
    from quanta import sig as xsig
    evil = AggregationLayer("evil", operator_seed=b"evil-op-99")
    core = copy.deepcopy(last_cert["core"])
    core[1] = settle.window_idx + 1           # plausible next window…
    core[2] = settle.prev_cert_hash           # chains correctly…
    core[3] = list(settle.anchored)           # state matches…
    forged = {"core": core,
              "sig": sphincs.sig_to_blob(evil.operator.sign(cert_sighash(core)))}
    try:
        settle.finalize(forged)
        print("    ✗ ACCEPTED (BUG!)")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    print("  (c) tampered spend submitted inside a window")
    bob.send_private(agg, alice.address(), 18, fee=2)
    bad = copy.deepcopy(agg.queue[-1])
    bad["outputs"][0]["cm"] = [c ^ 7 for c in bad["outputs"][0]["cm"]]
    agg.submit(bad)
    rep = agg.seal_window()
    settle.finalize(rep["cert"])
    print(f"    window accepted {rep['accepted']} of {rep['submitted']} "
          f"(tampered tx dropped in the crypto phase)")

    # ------------------------------------------------- summary
    banner("6 · FINAL LEDGER STATE")
    d = settle.describe()
    n_private = len(agg.pool)
    print(f"  windows finalized      : {d['windows_finalized']}")
    print(f"  anchored pool root     : {d['anchored_pool_root']}")
    print(f"  treasury balance       : {d['treasury_balance']:,} QUA")
    print(f"  operator fee vault     : {d['operator_vault']} QUA")
    print(f"  refuge notes           : {d['refuge_notes']} "
          f"({d['exits_folded']} exits folded, {d['exits_challenged']} "
          f"challenged)")
    print(f"  exit audit             : ok={d['audit_ok']} "
          f"({d['exit_intents']} intents ever filed)")
    print(f"  avg finalize time      : {d['avg_finalize_ms']:.1f} ms per window")
    print(f"  L2 note pool           : {len(agg.pool)} commitments "
          f"({len(agg.nullifiers)} nullifiers)")
    print(f"\n  L1 verified {d['windows_finalized']} windows covering "
          f"{n_private} note commitments with ONE signature")
    print("  and two roots per window — constant, whatever N grows to.")
    print(f"\n{LINE}\n  Quanta aggregation demo complete — toy parameters, "
          f"see DESIGN.md Part II.\n{LINE}")


if __name__ == "__main__":
    main()
