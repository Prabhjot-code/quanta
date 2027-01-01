"""v0.9 fixable-list tests: erasure-coded DA, Dandelion++ relay, DA-market
testnet mode, BLAKE3 hash backend, and the raised demo caps.
Run:  python3 -m unittest -v test_da
"""
import os
import random
import subprocess
import sys
import unittest

from quanta.erasure import encode, reconstruct, data_root
from quanta.hashing import encode as cenc, decode as cdec
from quanta.net import SimNet
from quanta.nulltree import SMT_DEPTH
from quanta.sphincs import TOP_HEIGHT


# ---------------------------------------------------------------------------
# A tiny node for network-mechanics tests
# ---------------------------------------------------------------------------

class EchoNode:
    def __init__(self, net, name):
        self.net = net
        self.name = name
        self.seen = []

    def on_message(self, msg):
        self.seen.append(msg)


class TestErasure(unittest.TestCase):
    """Reed–Solomon over GF(2^61−1): any k of n reconstructs exactly."""

    def _rand(self, n):
        rng = random.Random(n)
        return bytes(rng.randrange(256) for _ in range(rng.randrange(0, 3000)))

    def test_any_k_of_n_reconstructs(self):
        rng = random.Random(3)
        for (k, n) in [(3, 5), (4, 8), (2, 4), (5, 6), (1, 3), (6, 10)]:
            for t in range(3):
                data = self._rand(t + 7 * k)
                shares, root = encode(data, k, n)
                self.assertEqual(root, data_root(data))
                idx = list(range(n))
                rng.shuffle(idx)
                for size in range(k, n + 1):
                    got = reconstruct([shares[i] for i in idx[:size]], root)
                    self.assertEqual(got, data, (k, n, size))

    def test_below_k_fails_cleanly(self):
        data = b"erasure needs k shares" * 30
        shares, root = encode(data, 3, 5)
        self.assertIsNone(reconstruct(shares[:2], root))
        self.assertIsNone(reconstruct([], root))

    def test_tampered_share_detected(self):
        data = b"payload integrity" * 50
        shares, root = encode(data, 3, 6)
        bad = [bytes([shares[0][24] ^ 1]) + shares[0][25:], shares[1],
               shares[2]]
        self.assertIsNone(reconstruct(bad, root))
        # without a root the tamper is silent — the root is the check
        # (erasure-only code; not error-correcting — documented)

    def test_empty_and_tiny(self):
        for data in (b"", b"x", b"y" * 7, b"z" * 8):
            shares, root = encode(data, 2, 4)
            self.assertEqual(reconstruct(shares[:2], root), data)
            self.assertEqual(reconstruct(shares[2:4], root), data)

    def test_canonical_payload_roundtrip(self):
        """The DA blob is the canonical encoding of a tx list — roundtrips
        through erasure exactly."""
        txs = [[b"SPEND", [[1, 2, 3], [4, 5, 6]], [7, 8, 9], 2],
               [b"MINT", b"acc" * 10, 45, [[9, 9], [8, 8]]]]
        data = cenc(txs)
        shares, root = encode(data, 3, 5)
        got = reconstruct(shares[:3], root)
        self.assertEqual(cdec(got), txs)


class TestDandelion(unittest.TestCase):
    """Dandelion++ mechanics on the simulated fabric."""

    def _net(self, n_nodes, **kw):
        net = SimNet(dandelion=True, **kw)
        nodes = [EchoNode(net, f"n{i}") for i in range(n_nodes)]
        for nd in nodes:
            net.connect(nd)
        return net, nodes

    def test_delivery_completes_through_stem_then_fluff(self):
        net, nodes = self._net(6, stem_hops=3)
        net.broadcast("n0", {"kind": "TEST", "val": 42})
        steps = net.pump()
        self.assertLessEqual(steps, 20)
        for nd in nodes[1:]:
            kinds = [m["kind"] for m in nd.seen]
            self.assertIn("TEST", kinds, f"{nd.name} missed the fluff")
        # the origin also learns via the fluff — attributed to the fluffer
        fluffer = net.fluffs[0][1]
        for m in nodes[0].seen:
            if m["kind"] == "TEST":
                self.assertEqual(m["from"], fluffer)

    def test_stem_hops_traversed(self):
        net, _nodes = self._net(6, stem_hops=3)
        net.broadcast("n0", {"kind": "TEST"})
        net.pump()
        # stem_hops relays + 1 handoff-to-fluffer = stem_hops+1 stem entries
        self.assertEqual(len(net.stem_log), 4)
        self.assertEqual(net.stem_log[0][0], "n0")  # first hop from origin
        self.assertEqual(len(net.fluffs), 1)        # exactly one fluff
        self.assertNotEqual(net.fluffs[0][1], "n0")  # never the origin

    def test_fluff_reveals_fluffer_not_origin(self):
        """The anonymity property the mechanism buys: every observer
        attributes the message to the FLUFFER, never to the origin — the
        origin is excluded from the stem path entirely.
        (Sim caveat: mechanism only — full adversary modeling is out of
        scope for the fabric, honestly documented.)"""
        net, nodes = self._net(8, stem_hops=4)
        net.broadcast("n0", {"kind": "SECRET"})
        net.pump()
        self.assertEqual(len(net.fluffs), 1)
        fluffer = net.fluffs[0][1]
        self.assertNotEqual(fluffer, "n0")
        # no stem hop ever routed to the origin
        for _frm, to in net.stem_log:
            self.assertNotEqual(to, "n0")
        for nd in nodes[1:]:
            if nd.name == fluffer:
                continue
            senders = {m.get("from") for m in nd.seen
                       if m.get("kind") == "SECRET"}
            self.assertEqual(senders, {fluffer},
                             f"{nd.name} saw senders {senders}")
            self.assertNotIn("n0", senders)

    def test_normal_broadcast_unaffected_when_off(self):
        net = SimNet()
        nodes = [EchoNode(net, f"n{i}") for i in range(4)]
        for nd in nodes:
            net.connect(nd)
        net.broadcast("n0", {"kind": "X"})
        net.pump()
        self.assertEqual(len(net.stem_log), 0)
        for nd in nodes[1:]:
            self.assertTrue(any(m["kind"] == "X" for m in nd.seen))


class TestRaisedCaps(unittest.TestCase):
    """v0.9 demo-cap raises (SMT depth, SLH leaf space)."""

    def test_smt_depth_32(self):
        self.assertEqual(SMT_DEPTH, 32)   # index collisions need ~2^16 nfs

    def test_slh_leaf_space_2pow13(self):
        self.assertEqual(TOP_HEIGHT, 13)  # ~90 sigs/key before birthday risk

    def test_smt_uses_full_depth_in_proofs(self):
        from quanta.nulltree import NullifierSet, verify_membership
        s = NullifierSet()
        nf = [11, 22, 33, 44, 55]
        s.add(nf)
        idx, path = s.membership_proof(nf)
        self.assertEqual(len(path), 32)    # full-depth sibling path


class TestDAMode(unittest.TestCase):
    """The sequencer publishes erasure-coded shares instead of direct
    WINDOW_DATA; every node reconstructs from any k."""

    def test_da_market_mode_end_to_end(self):
        from quanta.testnet import Testnet
        tn = Testnet(
            full_names=("l1-alpha", "l1-beta"),
            wallet_names=("alice", "bob"),
            da=(3, 8),
        )
        alice, bob = tn.wallets["alice"], tn.wallets["bob"]
        alice.request_faucet(100)
        bob.request_faucet(60)
        rep = tn.window()                    # window 1 via DA shares only
        # the faucet mints reached wallets purely by reconstruction
        self.assertEqual(alice.wallet.balance(), 100)
        self.assertEqual(bob.wallet.balance(), 60)
        # nodes rebuilt the window from >=3 of 8 shares
        for f in tn.full.values():
            self.assertGreaterEqual(len(f.da_done), 1)
        self.assertTrue(tn.consistency()["ok"])
        # a private payment settles through DA mode too
        alice.pay(bob, 30, fee=2)
        rep = tn.window()
        self.assertEqual(rep["accepted"], 1)
        self.assertEqual(alice.wallet.balance(), 68)
        self.assertEqual(bob.wallet.balance(), 90)
        self.assertTrue(tn.consistency()["ok"])

    def test_node_with_partial_shares_reconstructs(self):
        """Deterministic erasure scenario: a node that saw only the bare
        minimum k shares (lost n−k of them) still reconstructs the window
        exactly — the erasure property, exercised on a live collector."""
        from quanta.testnet import Testnet, window_data_bytes, \
            window_txs_from_data
        from quanta import erasure
        tn = Testnet(full_names=("l1-alpha",), wallet_names=("alice",),
                     da=(3, 10))
        tn.wallets["alice"].request_faucet(50)
        rep = tn.window()
        f = tn.full["l1-alpha"]
        w = tn.agg.impl.window_idx
        slot = f.da_shares[w]           # all 10 shares arrived
        self.assertEqual(len(slot), 10)
        root = erasure.data_root(window_data_bytes(rep["accepted_txs"]))
        # simulate loss: keep only 3 shares (delete 7)
        for j in sorted(slot.keys())[:7]:
            del slot[j]
        got = erasure.reconstruct(list(slot.values()), root)
        self.assertEqual(window_txs_from_data(got), rep["accepted_txs"])


class TestBlake3Backend(unittest.TestCase):
    """QUANTA_HASH=blake3 runs the whole protocol on BLAKE3 — the hash
    agility seam.  Skips if the optional package is missing."""

    def _have_blake3(self):
        try:
            import blake3  # noqa: F401
            return True
        except ImportError:
            return False

    BLAKE3_SNIPPET = r"""
import json
from quanta.hashing import xof_name, shake
assert xof_name() == "blake3", xof_name()
from quanta.wallet import Wallet
from quanta.chain import Ledger
f = Wallet("f", seed=b"bl3-f"); a = Wallet("a", seed=b"bl3-a")
b = Wallet("b", seed=b"bl3-b"); c = Wallet("c", seed=b"bl3-c")
L1 = Ledger(f.sig.pub, 1000)
for w in (f, a, b, c):
    L1.subscribe(w)
f.mint(L1, [(a.address(), 100), (b.address(), 60), (c.address(), 50)])
tx = a.send_private(L1, b.address(), 30, fee=2)
assert a.balance() == 68 and b.balance() == 90, (a.balance(), b.balance())
print(json.dumps({"backend": xof_name(), "ok": True}))
"""

    def test_blake3_runs_full_protocol(self):
        if not self._have_blake3():
            self.skipTest("blake3 package not installed")
        env = dict(os.environ, QUANTA_HASH="blake3")
        r = subprocess.run([sys.executable, "-c", self.BLAKE3_SNIPPET],
                           capture_output=True, text=True, env=env,
                           timeout=280, cwd=os.path.dirname(
                               os.path.abspath(__file__)))
        self.assertEqual(r.returncode, 0, msg=r.stderr[-2000:])
        self.assertIn('"backend": "blake3"', r.stdout)

    def test_shake_is_default_and_backend_switchable(self):
        from quanta.hashing import xof_name, shake
        self.assertEqual(xof_name(), "shake")
        # same input → same output under the active backend (stability
        # within a process; cross-backend outputs differ, by design)
        self.assertEqual(shake(b"T", b"x"), shake(b"T", b"x"))

    def test_blake3_import_fails_loudly_when_missing(self):
        """Consensus-critical: no silent fallback to shake."""
        if self._have_blake3():
            self.skipTest("blake3 installed — cannot test the failure path")
        env = dict(os.environ, QUANTA_HASH="blake3")
        r = subprocess.run([sys.executable, "-c", "import quanta.hashing"],
                           capture_output=True, text=True, env=env,
                           timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refusing to silently fall back", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
