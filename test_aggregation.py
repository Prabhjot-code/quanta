"""Aggregation-tier tests: note tree, batch verification, aggregator flow,
settlement finalization, and exits.  Run: python3 -m unittest -v test_aggregation
"""
import copy
import unittest

from quanta.hashing import shake, encode
from quanta import sig as xsig_mod
from quanta import sphincs
from quanta.aggregator import cert_sighash
from quanta.nulltree import verify_membership, verify_nonmembership


def xsig_blob(keypair, core):
    """Sign a certificate core with whatever family the keypair is."""
    sh = cert_sighash(core)
    if hasattr(keypair, "fors") or isinstance(keypair, sphincs.SLHKeyPair):
        return sphincs.sig_to_blob(keypair.sign(sh))
    return xsig_mod.sig_to_blob(keypair.sign(sh))
from quanta.lattice import (
    commit, small, prove_or, verify_or, prove_range, batch_verify_or,
    vecsub, vecscale, G, D,
)
from quanta.notetree import NoteTree, verify_witness, leaf_of, empty_root
from quanta.notes import nullifier
from quanta import tx as TX
from quanta import vm as VM
from quanta.chain import Ledger
from quanta.wallet import Wallet
from quanta.aggregator import AggregationLayer, collect_items
from quanta.settlement import SettlementChain, exit_aux


class TestNoteTree(unittest.TestCase):
    def test_witness_roundtrip(self):
        for n in (1, 2, 3, 5, 8, 13, 20, 130):
            tree = NoteTree()
            leaves = [shake(b"L", i.to_bytes(4, "little")) for i in range(n)]
            for lf in leaves:
                tree.append(lf)
            for i in range(n):
                path = tree.witness(i)
                self.assertTrue(
                    verify_witness(leaves[i], i, path, tree.root()),
                    f"witness failed n={n} i={i}",
                )

    def test_wrong_witness_fails(self):
        tree = NoteTree()
        leaves = [shake(b"L", i.to_bytes(4, "little")) for i in range(9)]
        for lf in leaves:
            tree.append(lf)
        path = tree.witness(3)
        self.assertFalse(verify_witness(leaves[4], 3, path, tree.root()))
        bad = list(path)
        bad[0] = shake(b"X", b"x")
        self.assertFalse(verify_witness(leaves[3], 3, bad, tree.root()))
        self.assertFalse(verify_witness(leaves[3], 3, path, tree.root()[:31] + b"\x01"))

    def test_empty_root(self):
        tree = NoteTree()
        self.assertEqual(tree.root(), empty_root())


class TestBatchVerify(unittest.TestCase):
    def _items(self, n):
        items = []
        for i in range(n):
            r = small(D)
            C = commit(i % 100, r)
            aux = shake(b"T", i.to_bytes(4, "little"))
            target = vecsub(C, vecscale(i % 100, G))
            items.append((prove_or([target], 0, r, aux), [target], aux))
        return items

    def test_batch_accepts_honest(self):
        items = self._items(20)
        self.assertTrue(all(verify_or(*it) for it in items))
        self.assertTrue(batch_verify_or(items))

    def test_batch_rejects_one_tampered(self):
        items = self._items(20)
        # tamper one statement: swap target to a different commitment
        r = small(D)
        bad_target = vecsub(commit(42, r), vecscale(42, G))
        items[7] = (items[7][0], [bad_target], items[7][2])
        self.assertFalse(all(verify_or(*it) for it in items))
        self.assertFalse(batch_verify_or(items))

    def test_batch_rejects_malformed(self):
        items = self._items(3)
        items.append(([[1, 2]], [None], b"a"))       # malformed proof
        self.assertFalse(batch_verify_or(items))
        self.assertTrue(batch_verify_or(self._items(5)))

    def test_range_proofs_batchable(self):
        from quanta.lattice import range_proof_items
        items = []
        for i in range(5):
            r = small(D)
            aux = shake(b"R", i.to_bytes(4, "little"))
            proof = prove_range(i * 40, r, aux)
            items.extend(range_proof_items(proof, commit(i * 40, r), aux))
        self.assertTrue(batch_verify_or(items))
        # one corrupted bit proof (targets swapped) → batch fails
        r = small(D)
        aux = b"z"
        proof = prove_range(10, r, aux)
        items2 = list(range_proof_items(proof, commit(10, r), aux))
        items2[0] = (items2[0][0], [items2[0][1][1], items2[0][1][0]], aux)
        self.assertFalse(batch_verify_or(items2))


class TestNullifierSet(unittest.TestCase):
    """The SMT over spent nullifiers — the trustless-challenge backbone."""

    def test_membership_and_nonmembership(self):
        from quanta.nulltree import (
            NullifierSet, verify_membership, verify_nonmembership,
        )
        s = NullifierSet()
        r_empty = s.root()
        a = [1, 2, 3, 4, 5]
        b = [9, 8, 7, 6, 5]
        s.add(a)
        root = s.root()
        self.assertNotEqual(root, r_empty)
        idx, path = s.membership_proof(a)
        self.assertTrue(verify_membership(a, idx, path, root))
        i2, p2 = s.nonmembership_proof(b)
        self.assertTrue(verify_nonmembership(b, i2, p2, root))
        self.assertFalse(verify_membership(b, i2, p2, root))
        self.assertFalse(verify_nonmembership(a, idx, path, root))

    def test_tampered_path_fails(self):
        from quanta.nulltree import (
            NullifierSet, verify_membership, verify_nonmembership,
        )
        s = NullifierSet()
        a = [5, 4, 3, 2, 1]
        s.add(a)
        root = s.root()
        idx, path = s.membership_proof(a)
        bad = list(path)
        bad[3] = shake(b"X", b"x")
        self.assertFalse(verify_membership(a, idx, bad, root))
        self.assertFalse(verify_membership(a, idx, path, root[:31] + b"\x01"))
        from quanta.nulltree import SMT_DEPTH
        wrong_idx = (idx + 1) % (1 << SMT_DEPTH)
        self.assertFalse(verify_membership(a, wrong_idx, path, root))

    def test_order_independence_and_growth(self):
        from quanta.nulltree import NullifierSet
        items = [[i, i, i, i, i] for i in range(20)]
        s1, s2 = NullifierSet(), NullifierSet()
        for it in items:
            s1.add(it)
        for it in reversed(items):
            s2.add(it)
        self.assertEqual(s1.root(), s2.root())     # tree is order-free
        s1.add([99, 99, 99, 99, 99])
        self.assertNotEqual(s1.root(), s2.root())

    def test_empty_set_nonmembership(self):
        from quanta.nulltree import NullifierSet, verify_nonmembership
        s = NullifierSet()
        root = s.root()
        nf = [7, 7, 7, 7, 7]
        idx, path = s.nonmembership_proof(nf)
        self.assertTrue(verify_nonmembership(nf, idx, path, root))
    def setUp(self):
        self.agg = AggregationLayer("agg", operator_seed=b"operator-seed-01")
        self.founder = Wallet("founder", seed=b"f-seed-01")
        self.alice = Wallet("alice", seed=b"a-seed-01")
        self.bob = Wallet("bob", seed=b"b-seed-01")
        self.carol = Wallet("carol", seed=b"c-seed-01")
        self.dave = Wallet("dave", seed=b"d-seed-01")
        for w in (self.founder, self.alice, self.bob, self.carol, self.dave):
            self.agg.subscribe(w)
        self.settle = SettlementChain(
            self.agg.operator_pub, self.founder.sig.pub, 21_000_000)

    def _deposit_and_mint(self):
        msg = encode([b"DEPOSIT", self.founder.sig.pub, 1000, self.agg.window_idx])
        self.agg.deposit(self.founder.sig.pub, 1000,
                         self.founder.sign_message(msg))
        self.founder.mint(self.agg, [
            (self.alice.address(), 50),
            (self.bob.address(), 40),
            (self.carol.address(), 25),
            (self.carol.address(), 25),
        ])
        rep = self.agg.seal_window()
        cert = rep["cert"]
        self.settle.finalize(cert)
        return rep

    def test_deposit_mint_seal_finalize(self):
        rep = self._deposit_and_mint()
        self.assertEqual(rep["accepted"], 1)
        self.assertEqual(self.alice.balance(), 50)
        self.assertEqual(self.carol.balance(), 50)
        self.assertEqual(self.settle.balances[self.founder.sig.pub],
                         21_000_000 - 1000)
        self.assertEqual(self.settle.anchored, rep["state_roots"])
        # mirror accounting: 1000 deposited, 140 minted
        self.assertEqual(self.agg.balances[self.founder.sig.pub], 1000 - 140)

    def test_private_payment_through_aggregator(self):
        self._deposit_and_mint()
        queued = len(self.agg.queue)
        self.alice.send_private(self.agg, self.bob.address(), 20, fee=2)
        self.assertEqual(len(self.agg.queue), queued + 1)  # queued, not sealed
        rep = self.agg.seal_window()
        self.settle.finalize(rep["cert"])
        self.assertEqual(rep["accepted"], 1)
        self.assertEqual(self.alice.balance(), 28)
        self.assertEqual(self.bob.balance(), 60)
        self.assertEqual(self.settle.vault, 2)

    def test_double_spend_within_window(self):
        self._deposit_and_mint()
        tx = self.alice.send_private(self.agg, self.bob.address(), 20, fee=2)
        self.agg.submit(copy.deepcopy(tx))      # same nullifier again
        rep = self.agg.seal_window()
        self.assertEqual(rep["accepted"], 1)
        self.assertEqual(len(rep["rejected"]), 1)
        self.assertIn("double spend", rep["rejected"][0][1])

    def test_tampered_tx_dropped(self):
        self._deposit_and_mint()
        good = self.alice.send_private(self.agg, self.bob.address(), 20, fee=2)
        bad = copy.deepcopy(good)
        bad["outputs"][0]["cm"] = [c ^ 3 for c in bad["outputs"][0]["cm"]]
        self.agg.submit(bad)
        rep = self.agg.seal_window()
        self.assertEqual(rep["accepted"], 1)
        self.assertEqual(rep["rejected"], [])   # dropped in crypto phase
        # tampered proof variant: flip a z in the or_proof
        bad2 = copy.deepcopy(good)
        bad2["outputs"][0]["cm"] = list(good["outputs"][0]["cm"])
        bad2["spend_proof"][0][2][0][0] += 1       # corrupt real-branch z
        self.agg.submit(bad2)
        rep2 = self.agg.seal_window()
        self.assertEqual(rep2["accepted"], 0)

    def test_forged_cert_rejected_by_settlement(self):
        self._deposit_and_mint()
        rep = self.agg.seal_window()
        cert = rep["cert"]
        self.settle.finalize(cert)
        # (a) replay: same cert again
        with self.assertRaises(ValueError):
            self.settle.finalize(cert)
        # (b) forged: an evil operator's signature on a valid next-window core
        self.alice.send_private(self.agg, self.bob.address(), 10, fee=2)
        rep2 = self.agg.seal_window()
        real_core = rep2["cert"]["core"]
        evil = AggregationLayer("evil", operator_seed=b"evil-seed-99")
        forged = {
            "core": real_core,
            "sig": xsig_blob(evil.operator, real_core),
        }
        with self.assertRaises(ValueError):
            self.settle.finalize(forged)

    def test_exit_and_refuge_spend(self):
        """Full non-cooperative exit flow: intent → fold → forced absorb →
        L2 re-spend rejected → refuge spend works → audit passes."""
        self._deposit_and_mint()
        # carol files exit intents for both notes — NO operator cooperation
        for key in list(self.carol.notes):
            self.carol.file_exit(self.settle, self.agg, key)
        self.assertEqual(len(self.settle.pending_exits), 2)

        # double intent rejected
        key, note = list(self.carol.notes.items())[0]
        with self.assertRaises(ValueError):
            self.carol.file_exit(self.settle, self.agg, key)

        # operator seals; L1 folds the intents into the anchored null-root
        rep = self.agg.seal_window()
        self.settle.finalize(rep["cert"])
        self.assertEqual(len(self.settle.exited_pool), 2)
        folded = self.settle.exits_folded_at(2)
        self.assertEqual(len(folded), 2)

        # the operator absorbs — MECHANICAL (enforced by cert validity)
        self.agg.absorb_exits(folded)

        # carol spends one exited note on L1 (full per-note verification)
        refuge = Ledger(self.founder.sig.pub, 0)
        refuge.pool = dict(self.settle.exited_pool)
        refuge.subscribe(self.dave)
        self.carol.send_private(refuge, self.dave.address(), 20, fee=5)
        self.assertEqual(self.dave.balance(), 20)

        # the other exited note cannot be re-spent on L2
        self.carol.send_private(self.agg, self.bob.address(), 20, fee=5)  # queued
        rep = self.agg.seal_window()
        reasons = [r[1] for r in rep["rejected"]]
        self.assertTrue(any("double spend" in r for r in reasons))
        self.settle.finalize(rep["cert"])          # chain stays consistent
        self.assertEqual(self.settle.audit()["ok"], True)

    def test_exit_absorption_is_forced_not_cooperative(self):
        """The core guarantee: an operator who does NOT absorb folded exits
        produces an invalid certificate — no goodwill required, the rule
        enforces itself.  Recovery = read L1's public log and re-seal."""
        self._deposit_and_mint()
        from quanta.lattice import commit
        key = list(self.carol.notes)[0]
        self.carol.file_exit(self.settle, self.agg, key)

        rep = self.agg.seal_window()               # window 2 (empty)
        self.settle.finalize(rep["cert"])           # L1 folds the exit
        folded = self.settle.exits_folded_at(2)

        # operator FORGETS to absorb before sealing the next window
        rep_bad = self.agg.seal_window()            # window 3, unabsorbed
        with self.assertRaises(ValueError) as err:
            self.settle.finalize(rep_bad["cert"])
        self.assertIn("state-before mismatch", str(err.exception))
        self.assertEqual(self.settle.window_idx, 2)  # unchanged on reject

        # recovery: re-chain onto L1's accepted cert, absorb, re-seal
        self.agg.resync(self.settle.prev_cert_hash)
        self.agg.absorb_exits(folded)
        rep_ok = self.agg.seal_window()
        self.settle.finalize(rep_ok["cert"])
        self.assertEqual(self.settle.window_idx, 4)  # window 3 was discarded

        # the exited note is now unspendable on L2
        self.carol.send_private(self.agg, self.bob.address(), 5)   # queued
        rep = self.agg.seal_window()
        self.assertTrue(any("double spend" in r[1] for r in rep["rejected"]))
        self.settle.finalize(rep["cert"])
        self.assertTrue(self.settle.audit()["ok"])

    def test_audit_log_detects_tampering(self):
        """The exit/audit log recomputes the whole chain; tampering breaks it."""
        self._deposit_and_mint()
        key = list(self.carol.notes)[0]
        self.carol.file_exit(self.settle, self.agg, key)
        rep = self.agg.seal_window()
        self.settle.finalize(rep["cert"])           # folds + promotes
        self.agg.absorb_exits(self.settle.exits_folded_at(2))
        rep = self.agg.seal_window()                # one more window after fold
        self.settle.finalize(rep["cert"])

        report = self.settle.audit()
        self.assertTrue(report["ok"])
        self.assertEqual(report["exits"], 1)
        self.assertGreaterEqual(report["windows"], 3)

        # tamper: silently drop the exit log entry → recompute diverges
        self.settle.exit_log.pop()
        report2 = self.settle.audit()
        self.assertFalse(report2["ok"])
        self.assertIn("mismatch", report2["reason"])

    def test_fraudulent_exit_is_challenged(self):
        """Spend a note on L2, then try to exit the same note: ANY party
        challenges TRUSTLESSLY with an SMT membership proof of the spent
        nullifier against the anchored root — no operator detection
        involved.  Intent voided; no refuge entry; audit passes."""
        self._deposit_and_mint()
        key, note = list(self.carol.notes.items())[0]
        saved = dict(note)           # carol keeps the secrets after spending
        self.carol.send_private(self.agg, self.bob.address(), 20, fee=5)
        rep = self.agg.seal_window()
        self.settle.finalize(rep["cert"])            # note spent on L2

        # carol kept the secrets and files a fraudulent exit intent
        # (note no longer in her wallet — construct the intent directly)
        from quanta.lattice import commit
        from quanta.settlement import exit_aux
        cm = commit(saved["v"], saved["r"])
        idx, path = self.agg.witness(cm)
        aux = exit_aux(encode(cm), self.settle.window_idx)
        _, range_proof, nf_proof = self.carol.build_exit_proofs(saved, aux)
        self.settle.exit_note(saved, path, idx, range_proof, cm, nf_proof)

        # …but ANY watcher challenges with a MEMBERSHIP PROOF against the
        # anchored nullifier-set root (not operator say-so):
        nf = nullifier(saved["nf_seed"])
        sidx, spath = self.agg.nf_membership_proof(nf)
        self.assertTrue(
            verify_membership(nf, sidx, spath, self.settle.anchored[2]))
        self.assertTrue(self.settle.challenge_exit_trustless(nf, sidx, spath))
        # a wrong proof does NOT void anything
        wrong_nf = [(x + 1) % (1 << 61) for x in nf]
        self.assertFalse(
            self.settle.challenge_exit_trustless(wrong_nf, sidx, spath))

        rep = self.agg.seal_window()
        self.settle.finalize(rep["cert"])            # nothing folds
        self.assertEqual(len(self.settle.exited_pool), 0)
        self.assertEqual(self.settle.exits_folded_at(3), [])
        self.assertTrue(self.settle.audit()["ok"])

    def test_freshness_nonmembership_proofs(self):
        """User-side freshness: prove "my note is not yet spent on L2"
        against the anchored SMT root — before spending it verifies; after
        spending it fails (membership flips instead)."""
        self._deposit_and_mint()
        rep = self.agg.seal_window()
        self.settle.finalize(rep["cert"])
        key, note = list(self.alice.notes.items())[0]
        nf = nullifier(note["nf_seed"])
        # unspent: non-membership proof verifies against the anchor
        idx, path = self.agg.nf_nonmembership_proof(nf)
        self.assertTrue(self.settle.verify_freshness(nf, idx, path))
        # spend the note on L2
        self.alice.send_private(self.agg, self.bob.address(), 10, fee=2)
        rep = self.agg.seal_window()
        self.settle.finalize(rep["cert"])
        # spent: membership now verifies, non-membership no longer does
        sidx, spath = self.agg.nf_membership_proof(nf)
        self.assertTrue(
            verify_membership(nf, sidx, spath, self.settle.anchored[2]))
        i2, p2 = self.agg.nf_nonmembership_proof(nf)
        self.assertFalse(self.settle.verify_freshness(nf, i2, p2))

    def test_finalize_is_o1(self):
        """Finalize cost must not depend on window size (within noise)."""
        self._deposit_and_mint()
        self.founder.mint(self.agg, [(self.alice.address(), 12)] * 15)
        rep = self.agg.seal_window()
        self.settle.finalize(rep["cert"])
        sizes = []
        for n_sends in (3, 12):
            for _ in range(n_sends):
                self.alice.send_private(self.agg, self.bob.address(), 10, fee=2)
            rep = self.agg.seal_window()
            self.settle.finalize(rep["cert"])
            sizes.append((n_sends, self.settle.finalize_ms[-1]))
        for n, ms in sizes:
            self.assertLess(ms, 200.0, f"finalize took {ms} ms for N={n}")


class TestDecoySampling(unittest.TestCase):
    """Gamma-family weighted ring decoys — Monero's lesson, encoded."""

    def test_decoy_weight_shape(self):
        from quanta.wallet import decoy_weight, DECOY_SHAPE, DECOY_SCALE
        import math
        self.assertEqual(decoy_weight(0), 1.0)          # (a+1)^...·e^0 = 1
        self.assertLess(decoy_weight(5), decoy_weight(1))
        self.assertLess(decoy_weight(40), decoy_weight(10))
        self.assertEqual(decoy_weight(-3), 1.0)          # negative ages clamp
        # matches the documented gamma-like formula exactly
        a = 17
        self.assertAlmostEqual(
            decoy_weight(a),
            (a + 1) ** (DECOY_SHAPE - 1) * math.exp(-a / DECOY_SCALE),
            places=12)
        # strictly decreasing over the demo horizon
        prev = decoy_weight(0)
        for age in range(1, 120):
            cur = decoy_weight(age)
            self.assertLess(cur, prev)
            prev = cur

    def test_young_notes_chosen_more_often(self):
        """Over many rings, freshly-created notes must appear as decoys
        more often than old ones (statistical, seeded → deterministic)."""
        import random as _random
        import types
        from quanta.wallet import Wallet, decoy_weight
        w = Wallet("w", seed=b"decoy-stat-test")
        pool = {}
        # created=10 (age 0) vs created=0 (age 10): weights 1 vs 0.264
        for i in range(6):
            cm = [i, i, i, i, i]          # cm[0] tags the group
            pool[encode(cm)] = {
                "script_hash": None,
                "tag": [0] * 5,
                "created": 10 if i < 3 else 0,
            }
        stub = types.SimpleNamespace(pool=pool, window_idx=10)
        _random.seed(7)
        young = old = 0
        real = [99, 99, 99, 99, 99]
        for _ in range(600):
            ring = w._build_ring(stub, real, [0] * 5)
            for cm, _tag in ring[1:]:
                if cm[0] < 3:              # created 10 → young (age 0)
                    young += 1
                else:                     # created 0 → old (age 10)
                    old += 1
        # weights 1 vs 0.264 → expected ratio ≈ 3.8:1; assert ≥ 2:1
        self.assertGreater(young, old * 2,
                           f"young={young} old={old} — sampling not weighted")


if __name__ == "__main__":
    unittest.main(verbosity=2)
