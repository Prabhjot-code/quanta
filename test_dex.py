"""DEX-leg tests (v0.10): two-asset commitments/proofs, the confidential
swap pool, conservation under adversarial flows, and the swap lifecycle.
Run:  python3 -m unittest -v test_dex
"""
import copy
import unittest

from quanta.hashing import shake, encode
from quanta.lattice import (
    commit, commit2, small, prove_or, verify_or, prove_range2, verify_range2,
    vecsub, vecadd, vecscale, G, G2, A, B, matvec, D, Q,
)
from quanta.notes import nullifier, nullifier_tag
from quanta.chain import Ledger
from quanta.wallet import Wallet
from quanta.dex import (
    DexWallet, SwapPool, create2, cm_of, tag_of, seal2, try_decrypt2,
    FEE_BPS,
)


class TestCommit2(unittest.TestCase):
    def test_homomorphism_both_assets(self):
        r1, r2, r3 = small(D), small(D), small(D)
        c = commit2(30, 12, [r1[k] + r2[k] + r3[k] for k in range(D)])
        self.assertEqual(
            vecadd(vecadd(commit2(10, 5, r1), commit2(20, 7, r2)),
                   commit2(0, 0, r3)),
            [x % Q for x in c])

    def test_generators_independent(self):
        # G2 must not be a small multiple of G (binding needs two
        # independent directions); random public vectors satisfy this
        # w.h.p. — sanity-checked here by the cross-difference norm.
        diff = [G[i] - G2[i] for i in range(len(G))]
        cross = sum(abs((d % Q) if (d % Q) < Q // 2 else Q - (d % Q))
                    for d in diff)
        self.assertGreater(cross, 2 ** 40)          # not a small relation

    def test_range2_honest_and_forged(self):
        r = small(D)
        aux = shake(b"R2-T", b"aux")
        p = prove_range2(200, 77, r, aux)
        self.assertTrue(verify_range2(p, commit2(200, 77, r), aux))
        self.assertFalse(verify_range2(p, commit2(201, 77, r), aux))
        self.assertFalse(verify_range2(p, commit2(200, 78, r), aux))
        self.assertFalse(verify_range2(p, commit2(200, 77, small(D)), aux))
        with self.assertRaises(ValueError):
            prove_range2(300, 5, r, aux)            # outside 8-bit range


class TestDexWallet(unittest.TestCase):
    def test_payload2_roundtrip_and_wrong_key(self):
        a = DexWallet("a", b"dex-a-seed")
        b = DexWallet("b", b"dex-b-seed")
        note = create2(31, 7)
        blob = seal2(a.address()[0], 31, 7, note["r"], note["nf_seed"])
        got = try_decrypt2(a.kem_sks, blob)
        self.assertEqual((got["v1"], got["v2"], got["r"], got["nf_seed"]),
                         (31, 7, note["r"], note["nf_seed"]))
        self.assertIsNone(try_decrypt2(b.kem_sks, blob))


class TestWireCodec(unittest.TestCase):
    def test_swap_and_mint2_wire_roundtrip(self):
        """SWAP/MINT2 serialize through the devnet wire codec and come
        back byte-identical (the DEX is devnet-transportable)."""
        from quanta.testnet import tx_to_wire, tx_from_wire
        from quanta.hashing import encode, decode
        ledger = Ledger(Wallet("genesis", seed=b"dex-wire-gen").sig.pub,
                        100_000)
        funder = DexWallet("funder", b"dex-wire-funder")
        ledger.balances[funder.base.sig.pub] = 10_000
        alice = DexWallet("alice", b"dex-wire-alice")
        pool = SwapPool("pool", b"dex-wire-pool")
        pool.seed(ledger, funder, 100, 100)
        m = funder.mint2(ledger, [(alice.address(), 50, 0)])
        alice.scan_swap(m)
        s = pool.build_swap(ledger, alice, 10, asset_in=1)
        for tx in (m, s):
            back = tx_from_wire(decode(encode(tx_to_wire(tx))))
            self.assertEqual(back, tx)


class TestSwapPool(unittest.TestCase):
    def setUp(self):
        self.ledger = Ledger(Wallet("genesis", seed=b"dex-gen").sig.pub,
                             100_000)
        self.funder = DexWallet("funder", b"dex-funder-seed")
        # transparent QUA for asset-1 minting comes from the funder's base
        self.ledger.balances[self.funder.base.sig.pub] = 50_000
        self.alice = DexWallet("alice", b"dex-alice-seed")
        self.bob = DexWallet("bob", b"dex-bob-seed")
        self.pool = SwapPool("pool", b"dex-pool-seed")
        # pool reserves are minted ON-chain — the rolling note is real
        self.pool.seed(self.ledger, self.funder, 200, 200)
        # fund users: alice asset-1; bob asset-2
        tx = self.funder.mint2(self.ledger, [
            (self.alice.address(), 100, 0),
            (self.bob.address(), 0, 60),
        ])
        for w in (self.alice, self.bob):
            w.scan_swap(tx)      # recipients scan the funding tx

    def test_funded_balances(self):
        self.assertEqual(self.pool.wallet.balance(1), 200)
        self.assertEqual(self.pool.wallet.balance(2), 200)
        self.assertEqual(self.alice.balance(1), 100)
        self.assertEqual(self.bob.balance(2), 60)

    def test_swap_lifecycle_and_conservation(self):
        q = self.pool.quote(40)
        self.assertGreater(q, 0)
        self.assertLess(q, 200)
        tx = self.pool.build_swap(self.ledger, self.alice, 40, asset_in=1)
        # assets moved confidentially
        self.assertEqual(self.alice.balance(1), 60)       # spent 40 asset-1
        self.assertEqual(self.alice.balance(2), q)          # received fill
        # pool conservation on the private book
        self.assertEqual(self.pool.wallet.balance(1), 240)
        self.assertEqual(self.pool.wallet.balance(2), 200 - q)
        # the chain saw NONE of it: no amounts in the tx's public fields
        self.assertNotIn("amount", tx)
        for out in tx["outputs"]:
            self.assertTrue(all(isinstance(x, int) for x in out["cm"]))
        # both input nullifiers (user's + pool's old note) are spent
        self.assertEqual(len(self.ledger.nullifiers), 2)

    def test_reverse_direction_swap(self):
        """Asset-2 → asset-1 (bob swapping the other way through the
        same pool note)."""
        q1 = self.pool.quote(40)
        self.pool.build_swap(self.ledger, self.alice, 40, asset_in=1)
        q2 = self.pool.quote(20, asset_in=2)
        tx = self.pool.build_swap(self.ledger, self.bob, 20, asset_in=2)
        self.assertEqual(self.bob.balance(2), 40)     # 60 − 20
        self.assertEqual(self.bob.balance(1), q2)
        self.assertEqual(self.pool.wallet.balance(1), 240 - q2)
        self.assertEqual(self.pool.wallet.balance(2), 200 - q1 + 20)

    def test_pool_note_is_single_rolling_note(self):
        """The pool is ONE two-asset note that rolls forward per swap."""
        tx = self.pool.build_swap(self.ledger, self.alice, 20, asset_in=1)
        pool_cm = tx["outputs"][-1]["cm"]           # pool output is last
        self.assertTrue(encode(pool_cm) in self.ledger.pool)
        self.assertEqual(self.pool.note["v1"], 220)

    def test_second_swap_uses_rolled_pool_note(self):
        tx1 = self.pool.build_swap(self.ledger, self.alice, 40, asset_in=1)
        # 240 + 20 would overflow the 8-bit demo range — use 10
        tx2 = self.pool.build_swap(self.ledger, self.alice, 10, asset_in=1)
        # pool_in of swap 2 = pool_out of swap 1 (the rolling note)
        pool_out1 = tx1["outputs"][-1]["cm"]
        self.assertEqual(tx2["pool_in"], pool_out1)
        self.assertEqual(len(self.ledger.nullifiers), 4)

    def test_non_conserving_swap_rejected(self):
        """A tampered output commitment breaks conservation.  Built with
        submit=False so the tx is FRESH (nullifiers unseen) — the
        rejection must come from the conservation proof, not from
        freshness."""
        tx = self.pool.build_swap(self.ledger, self.alice, 40, asset_in=1,
                                  submit=False)
        bad = copy.deepcopy(tx)
        bad["outputs"][0]["cm"] = [c + 5 for c in bad["outputs"][0]["cm"]]
        with self.assertRaises(ValueError) as cm_:
            self.ledger.submit(bad)
        self.assertIn("conservation", str(cm_.exception))

    def test_nullifier_double_spend_rejected(self):
        tx = self.pool.build_swap(self.ledger, self.alice, 40, asset_in=1)
        with self.assertRaises(ValueError):
            self.ledger.submit(copy.deepcopy(tx))     # replay both nfs

    def test_forged_nullifier_respend_rejected(self):
        """The SWAP analogue of the v0.4 bug: swap with FAKE nullifiers
        for real inputs.  Fresh tx, both nfs forged — freshness passes;
        the nullifiers are in the sighash, so the forged-nf proofs no
        longer match and validation rejects."""
        tx = self.pool.build_swap(self.ledger, self.alice, 40, asset_in=1,
                                  submit=False)
        bad = copy.deepcopy(tx)
        for i in range(2):
            bad["nfs"][i] = [(x + 999 + i) % (1 << 61) for x in bad["nfs"][i]]
        with self.assertRaises(ValueError) as cm_:
            self.ledger.submit(bad)
        self.assertIn("proof", str(cm_.exception))

    def test_corrupted_binding_proof_rejected(self):
        """Binding-specific: corrupt one z-element of a per-input
        nullifier-binding proof (sighash unchanged, conservation proof
        untouched) — the binding check itself must reject it."""
        tx = self.pool.build_swap(self.ledger, self.alice, 40, asset_in=1,
                                  submit=False)
        bad = copy.deepcopy(tx)
        rep0 = bad["binding_proofs"][0][0]        # [tlist, es, zs]
        rep0[2][0][0] = (rep0[2][0][0] + 7) % (1 << 61)
        with self.assertRaises(ValueError) as cm_:
            self.ledger.submit(bad)
        self.assertIn("nullifier-binding", str(cm_.exception))

    def test_quote_is_constant_product_with_fee(self):
        r1, r2 = 200, 200
        expect = int(int(r2 * 40 / (r1 + 40)) * (10_000 - FEE_BPS) / 10_000)
        self.assertEqual(self.pool.quote(40), expect)
        # price impact: bigger swap → worse rate
        self.assertLess(self.pool.quote(80) / 80, self.pool.quote(40) / 40)
        # symmetric direction quotes
        self.assertGreater(self.pool.quote(20, asset_in=2), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
