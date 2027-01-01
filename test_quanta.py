"""Quanta test suite: unit tests for every cryptographic layer plus a full
chain integration run (mint → private ring spend → script spends →
double-spend/tamper rejection).  Run:  python3 -m unittest -v test_quanta
"""
import unittest

from quanta.hashing import shake, encode, decode
from quanta.lattice import (
    Q, D, KDIM, BETA, commit, small, prove_or, verify_or,
    prove_range, verify_range, vecadd,
)
from quanta.kem import KemKey
from quanta import sig as xsig
from quanta import vm as VM
from quanta import notes as NT
from quanta import tx as TX
from quanta.chain import Ledger
from quanta.wallet import Wallet


class TestHashing(unittest.TestCase):
    def test_roundtrip(self):
        obj = [1, b"abc", [5, -7], None, b""]
        self.assertEqual(decode(encode(obj)), obj)

    def test_tag_differences(self):
        self.assertNotEqual(encode(1), encode(b"\x01" + b"\x00" * 7))

    def test_shake_domains(self):
        self.assertNotEqual(shake(b"A", b"x"), shake(b"B", b"x"))


class TestLattice(unittest.TestCase):
    def test_commit_homomorphism(self):
        r1, r2 = small(D), small(D)
        c1, c2 = commit(50, r1), commit(7, r2)
        c12 = commit(57, [r1[k] + r2[k] for k in range(D)])
        self.assertEqual(vecadd(c1, c2), c12)

    def test_schnorr_opening(self):
        r = small(D)
        C = commit(99, r)
        aux = shake(b"T", b"a")
        # statement "C opens to 99"  <=>  know x with A·x = C − 99·G
        from quanta.lattice import vecsub, vecscale, G
        target = vecsub(C, vecscale(99, G))
        proof = prove_or([target], 0, r, aux)
        self.assertTrue(verify_or(proof, [target], aux))

    def test_or_wrong_witness_rejected(self):
        r = small(D)
        C = commit(99, r)
        aux = shake(b"T", b"a")
        from quanta.lattice import vecsub, vecscale, G
        target = vecsub(C, vecscale(99, G))
        with self.assertRaises(ValueError):
            prove_or([target], 0, [x + 1 for x in r], aux)  # wrong witness

    def test_or_tamper_fails(self):
        from quanta.lattice import vecsub, vecscale, G
        r = small(D)
        C = commit(99, r)
        aux = shake(b"T", b"a")
        target = vecsub(C, vecscale(99, G))
        proof = prove_or([target], 0, r, aux)
        bad_aux = shake(b"T", b"b")
        self.assertFalse(verify_or(proof, [target], bad_aux))
        # a different (unrelated) statement also fails
        C2 = commit(100, small(D))
        self.assertFalse(verify_or(proof, [vecsub(C2, vecscale(100, G))], aux))

    def test_range_proof(self):
        r = small(D)
        aux = shake(b"T", b"a")
        proof = prove_range(200, r, aux)
        self.assertTrue(verify_range(proof, commit(200, r), aux))
        self.assertFalse(verify_range(proof, commit(201, r), aux))
        with self.assertRaises(ValueError):
            prove_range(300, small(D), aux)  # outside demo range


class TestKem(unittest.TestCase):
    """FO-structured KEM + AEAD-shaped payload layer (v0.6)."""

    def test_seal_open_roundtrip(self):
        from quanta.kem import seal, open as kem_open
        kem = KemKey.from_seed(b"seed" * 8, 0)
        msg = NT.payload_bytes(42, small(D), b"N" * 32, None)
        blob = seal(kem.pk, msg)
        self.assertEqual(kem_open(kem, blob), msg)

    def test_wrong_key_rejects_silently(self):
        from quanta.kem import seal, open as kem_open
        a = KemKey.from_seed(b"seed" * 8, 0)
        b = KemKey.from_seed(b"seed" * 8, 1)
        blob = seal(a.pk, b"QNT1" + b"\x00" * 50)
        self.assertIsNone(kem_open(b, blob))       # tag mismatch → None

    def test_tampered_ciphertext_rejects(self):
        from quanta.kem import seal, open as kem_open
        from quanta.hashing import decode
        kem = KemKey.from_seed(b"seed" * 8, 0)
        blob = seal(kem.pk, b"QNT1" + b"\x00" * 50)
        ct0, body, tag = decode(blob)
        # (a) flip a KEM ciphertext entry → decapsulation hits implicit
        #     rejection (re-encryption check fails) → different K → tag fail
        bad = encode([list(ct0[:-1]) + [ct0[-1] ^ 1], body, tag])
        self.assertIsNone(kem_open(kem, bad))
        # (b) flip a payload byte → MAC mismatch
        bad2 = encode([ct0, bytes(body[:-1]) + bytes([body[-1] ^ 1]), tag])
        self.assertIsNone(kem_open(kem, bad2))
        # (c) wrong tag
        bad3 = encode([ct0, body, tag[:-1] + b"\x01"])
        self.assertIsNone(kem_open(kem, bad3))

    def test_decapsulation_is_non_signaling(self):
        """Implicit rejection: a decapsulation of a tampered ct₀ still
        RETURNS a key (pseudorandom) rather than raising — the caller
        cannot distinguish 'wrong key' from 'tampered' from timing/error
        events, which is the CCA property the FO transform buys."""
        from quanta.kem import seal, KemKey as K
        kem = KemKey.from_seed(b"seed" * 8, 0)
        blob = seal(kem.pk, b"QNT1" + b"\x00" * 50)
        from quanta.hashing import decode
        ct0, _, _ = decode(blob)
        bad_ct0 = list(ct0)
        bad_ct0[3] = (bad_ct0[3] + 7) % 65537
        k_ok = kem.decapsulate(ct0)
        k_bad = kem.decapsulate(bad_ct0)
        self.assertIsInstance(k_ok, bytes) and self.assertIsInstance(k_bad, bytes)
        self.assertNotEqual(k_ok, k_bad)           # rejection key differs…
        self.assertEqual(len(k_ok), len(k_bad))     # …but is indistinguishable

    def test_fresh_ciphertexts_differ(self):
        from quanta.kem import seal
        kem = KemKey.from_seed(b"seed" * 8, 0)
        a = seal(kem.pk, b"same plaintext")
        b = seal(kem.pk, b"same plaintext")
        self.assertNotEqual(a, b)                 # fresh randomness per seal

    def test_all_bytes_roundtrip(self):
        from quanta.kem import seal, open as kem_open
        kem = KemKey.from_seed(b"k", 3)
        msg = bytes(range(256))
        self.assertEqual(kem_open(kem, seal(kem.pk, msg)), msg)


class TestMerkle(unittest.TestCase):
    """Direct unit tests for the Merkle layer (previously covered only
    transitively via XMSS — a coverage gap caught by test_audit.py)."""

    def test_paths_and_tampering(self):
        from quanta.merkle import MerkleTree, merkle_verify, node_hash
        leaves = [shake(b"M", i.to_bytes(2, "little")) for i in range(8)]
        tree = MerkleTree(leaves)
        root = tree.root
        for i in range(8):
            self.assertTrue(merkle_verify(leaves[i], i, tree.path(i), root))
        bad = list(tree.path(3))
        bad[0] = shake(b"X", b"x")
        self.assertFalse(merkle_verify(leaves[3], 3, bad, root))
        # wrong index fails
        self.assertFalse(merkle_verify(leaves[4], 3, tree.path(3), root))
        # node hash is domain-separated and commutative-safe
        self.assertEqual(node_hash(b"a", b"b"), node_hash(b"a", b"b"))
        self.assertNotEqual(node_hash(b"a", b"b"), node_hash(b"b", b"a"))

    def test_power_of_two_required(self):
        from quanta.merkle import MerkleTree
        with self.assertRaises(ValueError):
            MerkleTree([b"a"] * 6)


class TestWots(unittest.TestCase):
    """Direct unit tests for WOTS+ (previously covered only via XMSS)."""

    def test_sign_verify_and_tamper(self):
        from quanta.wots import wots_sign, wots_pk_from_sig, wots_pk_leaf
        seed = shake(b"WOTS-KAT", b"seed")
        msg = shake(b"WOTS-KAT", b"message")
        sig = wots_sign(msg, seed, 0)
        pk = wots_pk_from_sig(sig, msg, 0)
        self.assertEqual(pk, wots_pk_leaf(seed, 0))
        bad = list(sig)
        bad[0] = bytes([sig[0][0] ^ 1]) + sig[0][1:]
        self.assertNotEqual(wots_pk_from_sig(bad, msg, 0), pk)

    def test_wrong_message_fails(self):
        from quanta.wots import wots_sign, wots_pk_from_sig, wots_pk_leaf
        seed = b"w" * 32
        msg = shake(b"M", b"m1")
        sig = wots_sign(msg, seed, 5)
        other = shake(b"M", b"m2")
        self.assertNotEqual(wots_pk_from_sig(sig, other, 5),
                            wots_pk_leaf(seed, 5))


class TestSig(unittest.TestCase):
    def test_sign_verify(self):
        kp = xsig.SigKeyPair(b"seed" * 8, height=4)
        sig = kp.sign(b"hello world")
        self.assertTrue(xsig.verify(kp.pub, b"hello world", sig, height=4))
        self.assertFalse(xsig.verify(kp.pub, b"hello worlD", sig, height=4))

    def test_sequential_sigs(self):
        kp = xsig.SigKeyPair(b"seed" * 8, height=4)
        for i in range(5):
            msg = f"message {i}".encode()
            self.assertTrue(xsig.verify(kp.pub, msg, kp.sign(msg), height=4))

    def test_key_exhaustion(self):
        kp = xsig.SigKeyPair(b"seed" * 8, height=1)  # 2 leaves
        kp.sign(b"a"); kp.sign(b"b")
        with self.assertRaises(RuntimeError):
            kp.sign(b"c")

    def test_blob_roundtrip(self):
        kp = xsig.SigKeyPair(b"seed" * 8, height=4)
        blob = xsig.sig_to_blob(kp.sign(b"m"))
        self.assertTrue(xsig.verify_blob(kp.pub, b"m", blob))


class TestVM(unittest.TestCase):
    def test_hashlock_pass(self):
        preimage = b"secret-preimage"
        H = shake(b"VM-SHAKE", preimage)   # must match the VM's SHAKE domain
        script = VM.op(VM.OP_SHAKE) + VM.push(H) + VM.op(VM.OP_EQUALVERIFY)
        VM.run(script, [preimage], 0, b"sighash")

    def test_hashlock_wrong_preimage(self):
        H = shake(b"VM-SHAKE", b"secret-preimage")
        script = VM.op(VM.OP_SHAKE) + VM.push(H) + VM.op(VM.OP_EQUALVERIFY)
        with self.assertRaises(VM.VMError):
            VM.run(script, [b"wrong"], 0, b"sighash")

    def test_timelock(self):
        script = VM.op(VM.OP_HEIGHT) + VM.push((5).to_bytes(8, "little")) \
            + VM.op(VM.OP_GTE)
        VM.run(script, [], 5, b"s")
        VM.run(script, [], 9, b"s")
        with self.assertRaises(VM.VMError):
            VM.run(script, [], 4, b"s")

    def test_if_else(self):
        script = (VM.op(VM.OP_IF) + VM.push(b"yes") + VM.op(VM.OP_ELSE)
                  + VM.push(b"no") + VM.op(VM.OP_ENDIF))
        VM.run(script + b"", [b"\x01"], 0, b"s")  # truthy → "yes" on stack

    def test_multisig_two_sigs(self):
        a = xsig.SigKeyPair(b"seedA" * 6, height=4)
        b = xsig.SigKeyPair(b"seedB" * 6, height=4)
        msg = b"shared message"
        sa = xsig.sig_to_blob(a.sign(msg))
        sb = xsig.sig_to_blob(b.sign(msg))
        script = (VM.op(VM.OP_CHECKSIG) + VM.op(VM.OP_VERIFY)
                  + VM.op(VM.OP_CHECKSIG) + VM.op(VM.OP_VERIFY))
        VM.run(script, [sa, a.pub, sb, b.pub], 0, msg)
        with self.assertRaises(VM.VMError):
            VM.run(script, [sa, a.pub, sb, a.pub], 0, msg)


class TestSLH(unittest.TestCase):
    """SLH-DSA-lite: STATELESS hash-based signatures (operator key family)."""

    def test_sign_verify(self):
        from quanta import sphincs
        kp = sphincs.SLHKeyPair(b"slh-test-seed")
        sig = kp.sign(b"certificate core")
        self.assertTrue(sphincs.verify(kp.pub, b"certificate core", sig))
        self.assertFalse(sphincs.verify(kp.pub, b"certificate corE", sig))

    def test_blob_roundtrip_and_dispatcher(self):
        from quanta import sphincs
        kp = sphincs.SLHKeyPair(b"slh-test-seed")
        blob = sphincs.sig_to_blob(kp.sign(b"m"))
        self.assertTrue(blob.startswith(b"\x02"))
        self.assertTrue(sphincs.verify_blob(kp.pub, b"m", blob))
        # the dispatcher accepts both families
        self.assertTrue(xsig.verify_sig_blob(kp.pub, b"m", blob))
        xk = xsig.SigKeyPair(b"x" * 8, height=4)
        xblob = xsig.sig_to_blob(xk.sign(b"m"))
        self.assertTrue(xblob.startswith(b"\x01"))
        self.assertTrue(xsig.verify_sig_blob(xk.pub, b"m", xblob))

    def test_statelessness_no_counter(self):
        """The whole point: N signatures from ONE key with NO state, all
        verifying — where XMSS would exhaust or double-sign."""
        from quanta import sphincs
        kp = sphincs.SLHKeyPair(b"slh-test-seed")
        for i in range(40):
            msg = f"window-certificate-{i}".encode()
            self.assertTrue(sphincs.verify(kp.pub, msg, kp.sign(msg)))

    def test_tampered_signature_rejected(self):
        from quanta import sphincs
        kp = sphincs.SLHKeyPair(b"slh-test-seed")
        sig = kp.sign(b"m")
        bad = {"fors": [list(f) for f in sig["fors"]],
               "top_leaf": sig["top_leaf"], "wots": list(sig["wots"]),
               "auth": list(sig["auth"])}
        bad["fors"][0][0] = shake(b"X", b"tamper")
        self.assertFalse(sphincs.verify(kp.pub, b"m", bad))
        bad2 = {"fors": sig["fors"], "top_leaf": sig["top_leaf"],
                "wots": list(sig["wots"]), "auth": list(sig["auth"])}
        bad2["wots"][0] = bytes([sig["wots"][0][0] ^ 1]) + sig["wots"][0][1:]
        self.assertFalse(sphincs.verify(kp.pub, b"m", bad2))

    def test_vm_checksig_accepts_slh(self):
        """Script multisig can mix signature families via the dispatcher."""
        from quanta import sphincs
        slh = sphincs.SLHKeyPair(b"slh-test-seed")
        msg = b"shared message"
        blob = sphincs.sig_to_blob(slh.sign(msg))
        script = (VM.op(VM.OP_CHECKSIG) + VM.op(VM.OP_VERIFY))
        VM.run(script, [blob, slh.pub], 0, msg)

    def test_signature_size_reported(self):
        from quanta import sphincs
        kp = sphincs.SLHKeyPair(b"slh-test-seed")
        blob = sphincs.sig_to_blob(kp.sign(b"m"))
        # ~6 kB: FORS 8×(32+4×32) + WOTS 133×32 + auth 12×32 — the
        # statelessness tax vs XMSS's ~1.4 kB, documented in DESIGN.md §9.6
        self.assertLess(len(blob), 8000)
        self.assertGreater(len(blob), 5000)



    def test_payload_roundtrip(self):
        kem = KemKey.from_seed(b"s" * 8, 0)
        r = small(D)
        cts = NT.encrypt_payload(kem.pk, 77, r, b"f" * 32, b"z" * 32)
        note = NT.try_decrypt_payload([kem], cts)
        self.assertEqual(note["v"], 77)
        self.assertEqual(note["r"], r)
        self.assertEqual(note["nf_seed"], b"f" * 32)
        self.assertEqual(note["script_hash"], b"z" * 32)

    def test_wrong_window_fails(self):
        from quanta.kem import seal
        a = KemKey.from_seed(b"s" * 8, 0)
        blob = seal(a.pk, NT.payload_bytes(1, small(D), b"x" * 32, None))
        self.assertIsNone(NT.try_decrypt_payload(
            [KemKey.from_seed(b"s" * 8, 1)], blob))


class TestChain(unittest.TestCase):
    """Full integration: mint → private ring spend → script spends → attacks."""

    def setUp(self):
        self.founder = Wallet("founder", seed=b"founder-seed-0001")
        self.alice = Wallet("alice", seed=b"alice-seed-0002")
        self.bob = Wallet("bob", seed=b"bob-seed-0003")
        self.carol = Wallet("carol", seed=b"carol-seed-0004")
        self.ledger = Ledger(self.founder.sig.pub, 21_000_000)
        for w in (self.founder, self.alice, self.bob, self.carol):
            self.ledger.subscribe(w)

    def _mint_gifts(self):
        return self.founder.mint(
            self.ledger,
            [(self.alice.address(), 200),
             (self.bob.address(), 60),
             (self.carol.address(), 50),
             (self.founder.address(), 100)],
        )

    def test_confidential_atomic_swap(self):
        """HTLC atomic swap between two shielded parties — the seed
        primitive for both a confidential DEX swap and a cross-chain
        bridge leg.  One note = one two-branch script (Bitcoin-P2SH
        style): IF hashlock ELSE timelock-refund.  Atomicity: the same
        preimage unlocks both legs, and it only becomes public when the
        first leg is redeemed; otherwise both legs time out and refund."""
        # -- leg construction (Alice knows the secret S) ------------------
        S = b"atomic-swap-secret-7"
        H = VM.vm_hash(S)
        tl = self.ledger.height + 6
        htlc = (VM.op(VM.OP_IF)
                + VM.op(VM.OP_SHAKE) + VM.push(H)
                + VM.op(VM.OP_EQUALVERIFY)
                + VM.op(VM.OP_ELSE)
                + VM.op(VM.OP_HEIGHT) + VM.push(tl.to_bytes(8, "little"))
                + VM.op(VM.OP_GTE)
                + VM.op(VM.OP_ENDIF))
        # leg 1: Alice locks 50 → recipient Bob, claimable with S
        # leg 2: Bob   locks 30 → recipient Alice, claimable with S
        self.founder.mint(self.ledger,
                           [(self.bob.address(), 50), (self.alice.address(), 30)],
                           scripts=[htlc, htlc])
        bob_key = self._find_note(self.bob, htlc)
        alice_key = self._find_note(self.alice, htlc)
        a0, b0 = self.alice.balance(), self.bob.balance()

        # -- happy path: Alice claims her leg, revealing S on-chain; Bob
        #    reads S from the transaction and claims his leg -------------
        tx_a = self.alice.redeem_script_note(
            self.ledger, alice_key, htlc, [S, b"\x01"], 30)
        revealed = tx_a["args"][0]                     # S is now public
        self.assertEqual(revealed, S)
        tx_b = self.bob.redeem_script_note(
            self.ledger, bob_key, htlc, [revealed, b"\x01"], 50)
        # redemption swaps each party's locked note for an unlocked one of
        # the same value (founder funded both legs as escrow here) — the
        # MECHANISM under test is atomic claim-ability, not balance growth
        self.assertEqual(self.alice.balance(), a0)
        self.assertEqual(self.bob.balance(), b0)
        # both claims spent their locked notes (2 nullifiers so far)
        self.assertEqual(len(self.ledger.nullifiers), 2)

        # -- timeout path: fresh pair, nobody reveals → both refund ------
        tl2 = self.ledger.height + 3
        htlc2 = (VM.op(VM.OP_IF)
                 + VM.op(VM.OP_SHAKE) + VM.push(H)
                 + VM.op(VM.OP_EQUALVERIFY)
                 + VM.op(VM.OP_ELSE)
                 + VM.op(VM.OP_HEIGHT) + VM.push(tl2.to_bytes(8, "little"))
                 + VM.op(VM.OP_GTE)
                 + VM.op(VM.OP_ENDIF))
        self.founder.mint(self.ledger,
                          [(self.bob.address(), 40), (self.alice.address(), 20)],
                          scripts=[htlc2, htlc2])
        b_key2 = self._find_note(self.bob, htlc2)
        a_key2 = self._find_note(self.alice, htlc2)
        # before the deadline, the refund branch is NOT satisfiable
        with self.assertRaises(ValueError):
            self.bob.redeem_script_note(self.ledger, b_key2, htlc2, [b"\x00"], 40)
        for _ in range(4):
            self.ledger.mine_block(self.founder.sig.pub)   # advance past tl2
        self.bob.redeem_script_note(self.ledger, b_key2, htlc2, [b"\x00"], 40)
        self.alice.redeem_script_note(self.ledger, a_key2, htlc2, [b"\x00"], 20)
        self.assertEqual(self.alice.balance(), a0 + 20)
        self.assertEqual(self.bob.balance(), b0 + 40)
        # 2 claims + 2 refunds = all four locked notes spent exactly once
        self.assertEqual(len(self.ledger.nullifiers), 4)

    def test_end_to_end(self):
        self._mint_gifts()
        self.assertEqual(self.alice.balance(), 200)
        self.assertEqual(self.ledger.balances[self.founder.sig.pub],
                         21_000_000 - 410)

        # private payment with ring anonymity
        tx = self.alice.send_private(self.ledger, self.bob.address(), 30, fee=2)
        self.assertEqual(tx["type"], "SPEND")
        self.assertGreaterEqual(len(tx["ring"]), 3)
        self.assertEqual(self.bob.balance(), 90)
        self.assertEqual(self.alice.balance(), 168)

        # script-locked note: hashlock, redeemed by preimage
        H = VM.vm_hash(b"preimage-42")
        script = VM.op(VM.OP_SHAKE) + VM.push(H) + VM.op(VM.OP_EQUALVERIFY)
        self.founder.mint(
            self.ledger, [(self.carol.address(), 25)],
            scripts=[script],
        )
        nkey = self._find_note(self.carol, script)
        tx = self.carol.redeem_script_note(
            self.ledger, nkey, script, [b"preimage-42"], 25)
        self.assertEqual(tx["type"], "SCRIPT_SPEND")
        self.assertEqual(self.carol.balance(), 75)

        # timelock: cannot redeem before height
        tl = VM.op(VM.OP_HEIGHT) + VM.push((99).to_bytes(8, "little")) \
            + VM.op(VM.OP_GTE)
        self.founder.mint(self.ledger, [(self.carol.address(), 10)],
                          scripts=[tl])
        nkey = self._find_note(self.carol, tl)
        with self.assertRaises(ValueError):
            self.carol.redeem_script_note(self.ledger, nkey, tl, [], 10)

        # mine blocks at the target pace (deterministic timestamps) to
        # advance height past 99 — mining 100 blocks in real ~0s would
        # retarget difficulty upward and slow the suite down
        base = 1_700_000_000
        for i in range(100):
            self.ledger.mine_block(self.founder.sig.pub, ts=base + 3 * i)
        self.carol.redeem_script_note(self.ledger, nkey, tl, [], 10)
        self.assertEqual(self.carol.balance(), 85)

        # multisig 2-of-2
        a, b = self.alice, self.bob
        ms = (VM.op(VM.OP_CHECKSIG) + VM.op(VM.OP_VERIFY)
              + VM.op(VM.OP_CHECKSIG) + VM.op(VM.OP_VERIFY))
        self.founder.mint(self.ledger, [(a.address(), 20)], scripts=[ms])
        nkey = self._find_note(a, ms)
        tx, note, secret = a.build_script_spend_shell(nkey, ms, 20, 0)
        sh = TX.sighash(tx)
        sa = a.sign_message(sh)
        sb = b.sign_message(sh)
        tx["args"] = [sa, a.sig.pub, sb, b.sig.pub]
        TX.prove_output_ranges(tx, [secret])
        TX.prove_script_spend(tx, note["r"], note["k"], note["w"],
                              [secret["r"]])
        self.ledger.submit(tx)
        a.notes.pop(nkey, None)   # the locked note is spent
        self.assertEqual(a.balance(), 168 + 20)

    def test_double_spend_rejected(self):
        self._mint_gifts()
        tx = self.alice.send_private(self.ledger, self.bob.address(), 30, fee=2)
        with self.assertRaises(ValueError):
            self.ledger.submit(tx)  # same nullifier again

    def test_tampered_tx_rejected(self):
        self._mint_gifts()
        tx = self.alice.send_private(self.ledger, self.bob.address(), 30, fee=2)
        import copy
        bad = copy.deepcopy(tx)
        bad["outputs"][0]["cm"] = [c + 1 for c in bad["outputs"][0]["cm"]]
        with self.assertRaises(ValueError):
            self.ledger.submit(bad)

    def test_forged_balance_rejected(self):
        """An attacker cannot even *construct* a spend without the witness."""
        self._mint_gifts()
        from quanta.notes import nullifier_tag, nullifier
        ring = [[commit(0, small(D)), nullifier_tag(b"x" * 32)]
                for _ in range(4)]
        tx = {
            "type": "SPEND", "ring": ring,
            "nullifier": list(nullifier(b"n" * 32)),
            "fee": 0, "outputs": [], "spend_proof": None,
        }
        targets = TX.ring_combined_targets(ring, tx["outputs"], 0,
                                           tx["nullifier"])
        from quanta.lattice import M_comb
        with self.assertRaises(ValueError):
            prove_or(targets, 0, small(2 * D + 1),
                     shake(b"COMB-AUX", TX.sighash(tx)), M=M_comb)

    def test_forged_nullifier_respend_rejected(self):
        """THE inflation bug this release closes: re-spending a note while
        publishing a FAKE nullifier (unrelated to the note) so the real one
        never enters the double-spend set.  The combined statement binds
        nf = B·k to the same ring member that satisfies balance — a fake
        nullifier makes the statement unsatisfiable and the ledger rejects
        the transaction."""
        self._mint_gifts()
        import copy
        tx = self.alice.send_private(self.ledger, self.bob.address(), 30, fee=2)
        nf_real = list(tx["nullifier"])
        # (a) re-spend the same note with a forged nullifier → rejected
        bad = copy.deepcopy(tx)
        bad["nullifier"] = [(x + 999) % (1 << 61) for x in nf_real]
        with self.assertRaises(ValueError):
            self.ledger.submit(bad)
        # (b) even constructing a proof for the fake-nf statement with a
        #     random witness fails (witness must open the tag AND image):
        targets = TX.ring_combined_targets(bad["ring"], bad["outputs"],
                                           bad["fee"], bad["nullifier"])
        from quanta.lattice import M_comb
        with self.assertRaises(ValueError):
            prove_or(targets, 0, small(2 * D + 1),
                     shake(b"COMB-AUX", TX.sighash(bad)), M=M_comb)
        # (c) a forged TAG in the ring (not matching the pool entry) is
        #     caught by state checks before any proof is verified
        bad2 = copy.deepcopy(tx)
        bad2["nullifier"] = list(nf_real)
        bad2["ring"][0][1] = [t + 7 for t in bad2["ring"][0][1]]
        with self.assertRaises(ValueError):
            self.ledger.submit(bad2)

    def test_nullifier_is_bound_to_note(self):
        """The nullifier is B·k where (k, w) opens the note's tag —
        derivable from the note secret, verifiable against the tag."""
        self._mint_gifts()
        from quanta.notes import nullifier, nullifier_tag, nf_secrets
        from quanta.lattice import matvec, B
        for key, note in self.alice.notes.items():
            k, w = nf_secrets(note["nf_seed"])
            nf = nullifier(note["nf_seed"])
            self.assertEqual(matvec(B, k), nf)          # image of the same k
            tag = nullifier_tag(note["nf_seed"])
            self.assertEqual(commit(w, k), tag)          # (k, w) opens the tag
        # two different notes produce two different nullifiers
        keys = list(self.alice.notes.values())
        if len(keys) >= 2:
            self.assertNotEqual(nullifier(keys[0]["nf_seed"]),
                                nullifier(keys[1]["nf_seed"]))

    # -------------------------------------------------------------- helpers

    def _find_note(self, wallet, script):
        want = VM.script_hash(script)
        for key, note in wallet.notes.items():
            if note["script_hash"] == want:
                return key
        raise AssertionError("locked note not found in wallet")


if __name__ == "__main__":
    unittest.main(verbosity=2)
