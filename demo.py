#!/usr/bin/env python3
"""Quanta end-to-end demo: a post-quantum private smart-contract coin.

Runs a full economy on a single node:
  genesis → confidential mints → private ring payments → script contracts
  (hashlock HTLC / timelock / 2-of-2 multisig) → attack attempts
  (double-spend, tampering, forgery) → final explorer view.

Run:  python3 demo.py
"""
import copy

from quanta.hashing import shake, encode
from quanta import tx as TX
from quanta import vm as VM
from quanta.chain import Ledger
from quanta.lattice import small, prove_or, M_comb
from quanta.wallet import Wallet

LINE = "=" * 78


def banner(title):
    print(f"\n{LINE}\n  {title}\n{LINE}")


def main():
    print("Quanta — post-quantum private smart-contract cash (demo)")

    # ---------------------------------------------------------------- genesis
    banner("0 · GENESIS — a one-node Quanta economy")
    founder = Wallet("founder", seed=b"quanta-demo-founder-01")
    alice = Wallet("alice", seed=b"quanta-demo-alice-02")
    bob = Wallet("bob", seed=b"quanta-demo-bob-03")
    carol = Wallet("carol", seed=b"quanta-demo-carol-04")
    dave = Wallet("dave", seed=b"quanta-demo-dave-05")
    wallets = [founder, alice, bob, carol, dave]

    ledger = Ledger(founder.sig.pub, 21_000_000)
    for w in wallets:
        ledger.subscribe(w)
    print("  supply            21,000,000 QUA → founder (transparent account)")
    print(f"  founder account   {founder.sig.pub.hex()[:24]}…  (XMSS root)")
    print("  PQ primitives     WOTS+/Merkle sigs · SIS commitments · "
          "Σ-protocols · toy-LWE KEM")

    # ---------------------------------------------------------------- mint
    banner("1 · MINT — confidential notes from the transparent account")
    print("  founder converts 455 QUA into five shielded notes (Alice 200,\n"
          "  Bob 60, Carol 50, Dave 45, founder 100).  The mint is signed with\n"
          "  the founder's hash-based key; each output carries a lattice\n"
          "  commitment + range proof + LWE-encrypted note secret.")
    mint = founder.mint(ledger, [
        (alice.address(), 200),
        (bob.address(), 60),
        (carol.address(), 50),
        (dave.address(), 45),
        (founder.address(), 100),
    ])
    ledger.mine_block(founder.sig.pub)
    print(f"  network view: {ledger.describe(mint)}")
    print(f"  private view : alice={alice.balance()} bob={bob.balance()} "
          f"carol={carol.balance()} dave={dave.balance()} founder={founder.balance()}")
    print(f"  note pool    : {len(ledger.pool)} commitments "
          "(spent-ness tracked only via nullifiers)")

    # ---------------------------------------------------------------- private payment
    banner("2 · PRIVATE PAYMENT — ring-anonymous, confidential transfer")
    print("  Alice pays Bob 30 QUA, fee 2, change 168.  Her real input note is\n"
          "  hidden in a ring of commitments drawn from the whole pool.  The\n"
          "  network verifies, for *some* ring member, that\n"
          "        value − outputs − fee ≡ 0\n"
          "  via a zero-knowledge sigma OR-proof — no amount, sender or\n"
          "  recipient is revealed; authorization *is* the proof, so nothing\n"
          "  links Alice's identity to the payment.")
    spend = alice.send_private(ledger, bob.address(), 30, fee=2)
    ledger.mine_block(founder.sig.pub)
    print(f"  network view: {ledger.describe(spend)}")
    print(f"  ring members : {[shake(b'CM-ID', encode(C)).hex()[:8] for C in spend['ring']]}")
    print(f"  private view : alice={alice.balance()} bob={bob.balance()} "
          "(bob's note decrypted from the tx)")

    # ---------------------------------------------------------------- HTLC hashlock
    banner("3 · SMART CONTRACT #1 — hash-locked note (HTLC leg)")
    preimage = b"the-ribbon-is-red"
    H = VM.vm_hash(preimage)
    hashlock = VM.op(VM.OP_SHAKE) + VM.push(H) + VM.op(VM.OP_EQUALVERIFY)
    print("  founder locks 25 QUA for Carol under H = SHAKE(preimage).  Only a\n"
          "  commitment to the note is on-chain; publishing the preimage\n"
          "  unlocks it — the note's *value stays confidential* throughout.")
    founder.mint(ledger, [(carol.address(), 25)], scripts=[hashlock])
    print("  carol attempts to redeem without the preimage…")
    nkey = next(k for k, n in carol.notes.items()
                if n["script_hash"] == VM.script_hash(hashlock))
    try:
        carol.redeem_script_note(ledger, nkey, hashlock, [b"wrong"], 25)
        print("    ✗ ACCEPTED (BUG!)")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")
    tx = carol.redeem_script_note(ledger, nkey, hashlock, [preimage], 25)
    ledger.mine_block(founder.sig.pub)
    print(f"  carol redeems with the true preimage → network view: {ledger.describe(tx)}")
    print(f"  carol balance: {carol.balance()} QUA")

    # ---------------------------------------------------------------- timelock
    banner("4 · SMART CONTRACT #2 — time-locked note")
    tl = (VM.op(VM.OP_HEIGHT) + VM.push((4).to_bytes(8, "little"))
          + VM.op(VM.OP_GTE))
    print("  founder sends Dave 20 QUA locked until block height 4 (current\n"
          "  height: 3).  The lock is a VM script evaluated against the block\n"
          "  height — amounts remain confidential.")
    founder.mint(ledger, [(dave.address(), 20)], scripts=[tl])
    nkey = next(k for k, n in dave.notes.items()
                if n["script_hash"] == VM.script_hash(tl))
    print("  dave tries to redeem early, at height 3…")
    try:
        dave.redeem_script_note(ledger, nkey, tl, [], 20)
        print("    ✗ ACCEPTED (BUG!)")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")
    ledger.mine_block(founder.sig.pub)  # height → 4
    tx = dave.redeem_script_note(ledger, nkey, tl, [], 20)
    ledger.mine_block(founder.sig.pub)
    print(f"  at height 4 the script HEIGHT≥4 passes → dave={dave.balance()} QUA")
    print(f"  network view: {ledger.describe(tx)}")

    # ---------------------------------------------------------------- multisig
    banner("5 · SMART CONTRACT #3 — 2-of-2 multisig confidential note")
    ms = (VM.op(VM.OP_CHECKSIG) + VM.op(VM.OP_VERIFY)
          + VM.op(VM.OP_CHECKSIG) + VM.op(VM.OP_VERIFY))
    print("  founder locks 20 QUA to {alice AND bob both sign}.  The sighash\n"
          "  is final before the witness, so Alice and Bob each produce an\n"
          "  XMSS signature over it; both signatures go on the VM stack.")
    founder.mint(ledger, [(alice.address(), 20)], scripts=[ms])
    nkey = next(k for k, n in alice.notes.items()
                if n["script_hash"] == VM.script_hash(ms))
    tx, note, secret = alice.build_script_spend_shell(nkey, ms, 20, 0)
    sh = TX.sighash(tx)
    sig_a = alice.sign_message(sh)
    sig_b = bob.sign_message(sh)
    tx["args"] = [sig_a, alice.sig.pub, sig_b, bob.sig.pub]
    TX.prove_output_ranges(tx, [secret])
    TX.prove_script_spend(tx, note["r"], note["k"], note["w"], [secret["r"]])
    ledger.submit(tx)
    alice.notes.pop(nkey, None)
    ledger.mine_block(founder.sig.pub)
    print(f"  redeemed → alice={alice.balance()} QUA (168 change + 20 multisig)")
    print(f"  network view: {ledger.describe(tx)}")

    # ---------------------------------------------------------------- attacks
    banner("6 · ATTACK ATTEMPTS — all rejected by validation")
    print("  (a) double-spend: resubmitting Alice's already-confirmed payment")
    try:
        ledger.submit(spend)
        print("    ✗ ACCEPTED (BUG!)")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    print("  (b) tampering: flip one output commitment of a valid payment")
    bad = copy.deepcopy(spend)
    from quanta.notes import nullifier as _nf_of
    bad["nullifier"] = list(_nf_of(b"tamper-fresh" * 2))  # fresh nullifier…
    bad["outputs"][0]["cm"] = [c ^ 5 for c in bad["outputs"][0]["cm"]]
    try:
        ledger.submit(bad)
        print("    ✗ ACCEPTED (BUG!)")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    print("  (c) forgery: Eve tries to construct a spend with a fake witness")
    targets = TX.ring_combined_targets(spend["ring"], spend["outputs"], 0,
                                       spend["nullifier"])
    try:
        prove_or(targets, 0, small(2 * 16 + 1),
                 shake(b"COMB-AUX", TX.sighash(spend)), M=M_comb)
        print("    ✗ FORGED (BUG!)")
    except ValueError as e:
        print(f"    ✓ rejected at proof construction: {e}")

    print("  (d) forged nullifier: re-spend the note under a FAKE nullifier")
    import copy as _copy
    fake = _copy.deepcopy(spend)
    fake["nullifier"] = [(x + 4242) % (1 << 61) for x in spend["nullifier"]]
    try:
        ledger.submit(fake)
        print("    ✗ ACCEPTED (BUG — note re-spendable forever!)")
    except ValueError as e:
        print(f"    ✓ rejected: {e}")

    # ---------------------------------------------------------------- summary
    banner("7 · FINAL STATE — what the network can and cannot see")
    print(f"  blocks             : {len(ledger.blocks)}")
    print(f"  note pool          : {len(ledger.pool)} commitments, values hidden")
    print(f"  nullifiers         : {len(ledger.nullifiers)} (spent-ness, not linked to notes)")
    print(f"  fees collected     : {ledger.fees_collected} QUA")
    print(f"  transparent supply : {ledger.balances[founder.sig.pub]} QUA remains with founder")
    print("  network CANNOT see : amounts, senders, recipients, wallet balances")
    print("  private view       : "
          f"alice={alice.balance()} bob={bob.balance()} carol={carol.balance()} "
          f"dave={dave.balance()} founder={founder.balance()}")
    total_private = sum(w.balance() for w in wallets)
    total_minted = 455 + 25 + 20 + 20          # all founder mints in this demo
    # fees are destroyed from the private pool and swept to the miner's
    # transparent account at each mined block (§27) — the honest ledger
    expect = total_minted - ledger.fees_swept
    print(f"  conservation      : Σ private balances = {total_private} "
          f"vs {total_minted} minted − {ledger.fees_swept} swept fees = {expect}  ✓"
          if total_private == expect
          else f"  conservation      : MISMATCH {total_private} != {expect}")
    print(f"\n{LINE}\n  Quanta demo complete — toy parameters, see DESIGN.md §9.\n{LINE}")


if __name__ == "__main__":
    main()
