"""Devnet-0 tests: multi-node consistency, networked payments, trustless
fraud challenge, forged certs, partitions + catch-up, double-spends over the
wire, faucet caps, snapshot/restore, and the explorer artifact.
Run:  python3 -m unittest -v test_testnet
"""
import copy
import os
import tempfile
import unittest

from quanta.hashing import encode
from quanta.notes import nullifier
from quanta.aggregator import AggregationLayer, cert_sighash
from quanta import sphincs
from quanta.testnet import Testnet, AGG_NAME


def boot(**kw):
    full = kw.pop("full_names", ("l1-alpha", "l1-beta", "l1-gamma"))
    wallets = kw.pop("wallet_names", ("alice", "bob", "carol", "eve"))
    return Testnet(full_names=full, wallet_names=wallets, **kw)


def drip_and_seal(tn, amounts):
    for name, amt in amounts.items():
        tn.wallets[name].request_faucet(amt)
    return tn.window()


class TestBoot(unittest.TestCase):
    def test_boot_faucet_all_nodes_agree(self):
        tn = boot()
        rep = drip_and_seal(tn, {"alice": 100, "bob": 60, "carol": 50,
                                 "eve": 45})
        self.assertEqual(rep["accepted"], 4)          # 4 faucet drips = 4 mint txs
        c = tn.consistency()
        self.assertTrue(c["ok"], c)
        self.assertEqual(c["nodes"]["l1-alpha"]["window"], 1)
        balances = {n: w.wallet.balance()
                    for n, w in tn.wallets.items()}
        self.assertEqual(balances, {"alice": 100, "bob": 60, "carol": 50,
                                    "eve": 45})
        # every node debited the treasury for the faucet bootstrap deposit
        for f in tn.full.values():
            self.assertEqual(f.chain.balances[f.chain.treasury],
                             21_000_000 - 100_000)

    def test_faucet_cap_enforced(self):
        tn = boot(wallet_names=("eve",))
        for _ in range(6):                     # 6 × 25 = 150 = cap → 5 pass
            tn.wallets["eve"].request_faucet(25)
        tn.window()
        tn.net.pump()
        self.assertEqual(tn.wallets["eve"].wallet.balance(), 150)
        self.assertEqual(tn.faucet.drips["wallet-eve"], 150)
        # one more request is ignored (over cap)
        tn.wallets["eve"].request_faucet(25)
        tn.window()
        self.assertEqual(tn.wallets["eve"].wallet.balance(), 150)
        self.assertEqual(sum(tn.faucet.drips.values()), 150)


class TestNetworkFlows(unittest.TestCase):
    def test_private_payment_over_the_wire(self):
        tn = boot()
        drip_and_seal(tn, {"alice": 100, "bob": 60, "carol": 50})
        tn.wallets["alice"].pay(tn.wallets["bob"], 30, fee=2)
        rep = tn.window()
        self.assertEqual(rep["accepted"], 1)
        self.assertEqual(tn.wallets["alice"].wallet.balance(), 68)
        self.assertEqual(tn.wallets["bob"].wallet.balance(), 90)
        self.assertTrue(tn.consistency()["ok"])

    def test_double_spend_over_the_wire_rejected(self):
        tn = boot()
        drip_and_seal(tn, {"alice": 100, "bob": 60, "carol": 50})
        tx = tn.wallets["alice"].pay(tn.wallets["bob"], 30, fee=2)
        # replay the SAME transaction over the network
        tn.wallets["alice"].view.submit(copy.deepcopy(tx))
        rep = tn.window()
        self.assertEqual(rep["accepted"], 1)
        self.assertTrue(any("double spend" in r[1] for r in rep["rejected"]))
        self.assertTrue(tn.consistency()["ok"])


class TestExits(unittest.TestCase):
    def test_legit_exit_folds_on_all_nodes(self):
        tn = boot()
        drip_and_seal(tn, {"alice": 100, "bob": 60, "carol": 50, "eve": 45})
        carol = tn.wallets["carol"]
        key = next(iter(carol.wallet.notes))
        carol.file_exit(key)                       # broadcast intent
        tn.net.pump()
        rep = tn.window()                          # challenge period passes
        for f in tn.full.values():
            self.assertEqual(len(f.chain.exited_pool), 1)
            self.assertEqual(len(f.chain.exit_log), 1)
        self.assertTrue(tn.consistency()["ok"])
        self.assertTrue(all(f.chain.audit()["ok"] for f in tn.full.values()))
        # the window AFTER the fold must still be accepted: the sequencer
        # absorbed the folded nullifier from public intent tracking (the
        # forced-absorption rule of §19, exercised over the network)
        rep = tn.window()
        self.assertEqual(tn.consistency()["ok"], True)
        self.assertEqual(tn.full["l1-alpha"].chain.window_idx, 3)
        self.assertEqual(tn.agg.errors, [])        # no absorption failures

    def test_fraudulent_exit_challenged_trustlessly(self):
        tn = boot()
        drip_and_seal(tn, {"alice": 100, "bob": 60, "carol": 50, "eve": 45})
        eve = tn.wallets["eve"]
        saved = dict(next(iter(eve.wallet.notes.values())))
        eve.pay(tn.wallets["bob"], 20, fee=0)      # spend on L2
        rep = tn.window()                          # window 2 sealed + synced
        # eve files a fraudulent intent for the ALREADY-SPENT note
        eve.fraud_exit(saved)
        tn.net.pump()
        # l1-alpha (an INDEPENDENT sync node, not the operator) challenges
        # with its own SMT membership proof against the anchored root;
        # the challenge is GOSSIPED — every node verifies and voids it
        ok = tn.full["l1-alpha"].challenge_last_intent()
        self.assertTrue(ok)
        tn.net.pump()      # challenge reaches the other L1 nodes
        rep = tn.window()
        for f in tn.full.values():
            self.assertEqual(len(f.chain.exited_pool), 0)   # nothing folded
            self.assertEqual(len(f.chain.challenged_log), 1)
            self.assertTrue(f.chain.audit()["ok"])
        self.assertTrue(tn.consistency()["ok"])


class TestNetworkAttacks(unittest.TestCase):
    def test_forged_cert_rejected_by_every_node(self):
        tn = boot()
        drip_and_seal(tn, {"alice": 100, "bob": 60, "carol": 50})
        before = tn.consistency()
        # rogue broadcast: an evil operator's signature on a plausible
        # next-window core
        evil = AggregationLayer("evil", operator_seed=b"evil-devnet")
        core = copy.deepcopy(tn.full["l1-alpha"].last_cert["core"])
        core[1] = tn.full["l1-alpha"].chain.window_idx + 1
        core[2] = tn.full["l1-alpha"].chain.prev_cert_hash
        core[3] = list(tn.full["l1-alpha"].chain.anchored)
        forged = {"core": core,
                  "sig": sphincs.sig_to_blob(evil.operator.sign(
                      cert_sighash(core)))}
        tn.net.inject("rogue", {"kind": "CERT", "cert": forged})
        tn.net.pump()
        for f in tn.full.values():
            self.assertTrue(any("operator signature invalid" in a[1]
                                for a in f.alerts),
                            f.alerts)
        after = tn.consistency()
        self.assertTrue(after["ok"])
        self.assertEqual(after["nodes"], before["nodes"])   # state unchanged

    def test_partition_lag_and_catchup(self):
        tn = boot()
        drip_and_seal(tn, {"alice": 100, "bob": 60, "carol": 50})
        # split l1-gamma off from everyone else
        tn.net.partition([["l1-gamma"], ["sequencer", "faucet", "l1-alpha",
                                         "l1-beta", "wallet-alice",
                                         "wallet-bob", "wallet-carol",
                                         "wallet-eve"]])
        tn.wallets["alice"].pay(tn.wallets["bob"], 10, fee=0)
        rep = tn.window()                     # gamma misses this cert
        self.assertEqual(tn.full["l1-gamma"].chain.window_idx, 1)
        self.assertFalse(tn.consistency()["ok"])
        # heal + peer gossip (a node re-announces its last cert)
        tn.net.heal()
        tn.full["l1-alpha"].announce_last_cert()
        tn.net.pump()
        c = tn.consistency()
        self.assertTrue(c["ok"], c)
        self.assertEqual(tn.full["l1-gamma"].chain.window_idx, 2)


class TestOps(unittest.TestCase):
    def test_snapshot_restore_and_continue(self):
        tn = boot()
        drip_and_seal(tn, {"alice": 100, "bob": 60, "carol": 50})
        tn.wallets["alice"].pay(tn.wallets["bob"], 10, fee=0)
        tn.window()
        pre = tn.consistency()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "devnet.bin")
            size = tn.snapshot(path)
            self.assertGreater(size, 1000)
            tn2 = Testnet.from_snapshot(path)
            # restored state matches the pre-snapshot view
            self.assertEqual(tn2.consistency()["nodes"], pre["nodes"])
            self.assertEqual(tn2.wallets["alice"].wallet.balance(),
                             tn.wallets["alice"].wallet.balance())
            # and it CONTINUES: one more window seals and finalizes
            tn2.wallets["bob"].pay(tn2.wallets["carol"], 10, fee=0)
            rep = tn2.window()
            self.assertEqual(rep["accepted"], 1)
            c = tn2.consistency()
            self.assertTrue(c["ok"], c)
            self.assertEqual(c["nodes"]["l1-alpha"]["window"], 3)
            # balances carried across the restart
            self.assertEqual(tn2.wallets["carol"].wallet.balance(), 60)

    def test_explorer_artifact_written(self):
        tn = boot()
        drip_and_seal(tn, {"alice": 100, "bob": 60, "carol": 50})
        tn.wallets["alice"].pay(tn.wallets["bob"], 10, fee=0)
        tn.window()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "explorer.html")
            size = tn.write_explorer(path)
            self.assertGreater(size, 2000)
            html = open(path).read()
            self.assertIn("quanta-devnet-0", html)
            self.assertIn("__DATA__".replace("__DATA__", "const DATA ="),
                          html)      # template substituted, not literal
            self.assertNotIn("__DATA__", html)
            # snapshot payload JSON parses (embedded state is valid)
            import re
            m = re.search(r"const DATA = (\{.*?\});\n", html, re.S)
            self.assertIsNotNone(m)
            data = json_loads(m.group(1))
            self.assertEqual(data["windows"], 2)
            self.assertTrue(data["consistency"])
            self.assertEqual(len(data["nodes"]), 3)
            self.assertEqual(len(data["cert_chain"]), 2)

    def test_network_stats_visible(self):
        tn = boot()
        drip_and_seal(tn, {"alice": 100, "bob": 60})
        s = tn.net_stats()
        self.assertGreater(s["delivered"], 10)    # certs+windows gossiped
        self.assertEqual(s["dropped"], 0)
        self.assertGreaterEqual(s["nodes"], 6)


def json_loads(s):
    import json
    return json.loads(s)


if __name__ == "__main__":
    unittest.main(verbosity=2)
