"""Proof-of-work tests (v0.11): difficulty, retargeting, mining,
coinbase economics, and the receive-block attack surface.

Run:  python3 -m unittest -v test_pow
"""
import copy
import importlib.util
import subprocess
import sys
import time
import unittest

from quanta.hashing import shake, encode
from quanta import pow as POW
from quanta import tx as TX
from quanta.chain import Ledger
from quanta.wallet import Wallet

ZERO32 = b"\x00" * 32


def craft(ledger, txs, ts, difficulty=None, miner=None, prev=None,
          nonce_start=0, height=None):
    """Build a fully-mined block for `ledger`'s NEXT height WITHOUT
    appending — the test harness for the receive path."""
    prev = (ledger.blocks[-1]["hash"] if ledger.blocks else ZERO32) \
        if prev is None else prev
    txids = [shake(b"TX-ID", encode(TX.core(t)), outlen=8) for t in txs]
    diff = (ledger.difficulty if not ledger.blocks else
            POW.next_difficulty(ledger.blocks,
                                target_secs=ledger.target_block_secs)
            ) if difficulty is None else difficulty
    nonce, digest, tries = POW.mine(prev, height or len(ledger.blocks) + 1,
                                     ts, miner, txids, diff,
                                     start_nonce=nonce_start)
    return {"height": height or len(ledger.blocks) + 1, "prev": prev,
            "txs": txs, "txids": txids, "miner": miner, "ts": ts,
            "nonce": nonce, "difficulty": diff, "tries": tries,
            "hash": digest}


class TestPowPrimitives(unittest.TestCase):
    def test_leading_zero_bits(self):
        self.assertEqual(POW.leading_zero_bits(b"\x80" + b"\x00" * 31), 0)
        self.assertEqual(POW.leading_zero_bits(b"\x40" + b"\x00" * 31), 1)
        self.assertEqual(POW.leading_zero_bits(b"\x01" + b"\x00" * 31), 7)
        self.assertEqual(POW.leading_zero_bits(b"\x00\x00\x01" + b"\x00" * 29), 23)
        self.assertEqual(POW.leading_zero_bits(b"\xff" * 32), 0)

    def test_meets_threshold(self):
        h8 = b"\x00\x01" + b"\x00" * 30          # 15 zero bits
        self.assertTrue(POW.meets(h8, 8))
        self.assertTrue(POW.meets(h8, 15))
        self.assertFalse(POW.meets(h8, 16))

    def test_mine_finds_and_is_deterministic(self):
        args = (ZERO32, 1, 1_700_000_000, b"\x01" * 32, [b"\x02" * 8])
        n1, h1, t1 = POW.mine(*args, 10)
        n2, h2, t2 = POW.mine(*args, 10)
        self.assertEqual((n1, h1, t1), (n2, h2, t2))    # KAT-stable
        self.assertTrue(POW.meets(h1, 10))

    def test_pow_hash_commits_to_every_header_field(self):
        base = POW.pow_hash(ZERO32, 1, 100, b"\x01" * 32, [b"\x02" * 8], 0)
        changed = [
            POW.pow_hash(b"\x01" * 32, 1, 100, b"\x01" * 32, [b"\x02" * 8], 0),
            POW.pow_hash(ZERO32, 2, 100, b"\x01" * 32, [b"\x02" * 8], 0),
            POW.pow_hash(ZERO32, 1, 101, b"\x01" * 32, [b"\x02" * 8], 0),
            POW.pow_hash(ZERO32, 1, 100, b"\x09" * 32, [b"\x02" * 8], 0),
            POW.pow_hash(ZERO32, 1, 100, b"\x01" * 32, [b"\x03" * 8], 0),
            POW.pow_hash(ZERO32, 1, 100, b"\x01" * 32, [b"\x02" * 8], 1),
        ]
        for c in changed:
            self.assertNotEqual(base, c)

    def test_subsidy_halvings_and_total_cap(self):
        self.assertEqual(POW.subsidy(0), 50)
        self.assertEqual(POW.subsidy(99), 50)
        self.assertEqual(POW.subsidy(100), 25)
        self.assertEqual(POW.subsidy(300), 6)
        self.assertEqual(POW.subsidy(1_000), 0)
        self.assertEqual(POW.subsidy(10_000), 0)
        series = sum(POW.subsidy(h) for h in range(20_000))
        self.assertEqual(series, POW.MAX_MINEABLE)      # exactly 9,700

    def test_chain_work(self):
        blocks = [{"difficulty": d} for d in (1, 2, 3)]
        self.assertEqual(POW.chain_work(blocks), 2 + 4 + 8)


class TestRetarget(unittest.TestCase):
    @staticmethod
    def _blocks(diff, step, n):
        return [{"difficulty": diff, "ts": 1_000 + i * step}
                for i in range(n)]

    def test_short_history_keeps_difficulty(self):
        self.assertEqual(POW.next_difficulty(self._blocks(1, 2, 15)), 1)

    def test_fast_blocks_harder(self):
        # actual 15s vs want 32s → ~×2.13 → +1 bit
        self.assertEqual(POW.next_difficulty(self._blocks(1, 1, 16)), 2)

    def test_slow_blocks_easier(self):
        # actual 60s vs want 32s → ~×0.53 → −1 bit
        self.assertEqual(POW.next_difficulty(self._blocks(4, 4, 16)), 3)

    def test_window_step_clamped(self):
        # absurdly fast: factor 32,000 → but ±2 bits per window only
        self.assertEqual(POW.next_difficulty(self._blocks(10, 0, 16)), 12)

    def test_bounds_clamped(self):
        self.assertEqual(POW.next_difficulty(self._blocks(1, 0, 16)), 3)
        self.assertEqual(POW.next_difficulty(self._blocks(20, 10_000, 16)), 18)
        self.assertEqual(POW.next_difficulty(self._blocks(20, 10_000, 16),
                                            target_secs=1e9), 20)   # MAX cap


class TestMining(unittest.TestCase):
    def setUp(self):
        self.founder = Wallet("founder", seed=b"pow-founder-0001")
        self.alice = Wallet("alice", seed=b"pow-alice-0002")
        self.bob = Wallet("bob", seed=b"pow-bob-0003")
        self.ledger = Ledger(self.founder.sig.pub, 21_000_000)
        for w in (self.founder, self.alice, self.bob):
            self.ledger.subscribe(w)

    def test_first_block_mined_and_coinbase(self):
        b = self.ledger.mine_block(self.founder.sig.pub, ts=1_700_000_000)
        self.assertEqual(b["height"], 1)
        self.assertEqual(b["prev"], ZERO32)
        self.assertEqual(b["difficulty"], 1)
        self.assertTrue(POW.meets(b["hash"], b["difficulty"]))
        self.assertEqual(POW.pow_hash(b["prev"], b["height"], b["ts"],
                                       b["miner"], b["txids"],
                                       b["nonce"]), b["hash"])
        self.assertEqual(self.ledger.balances[self.founder.sig.pub],
                         21_000_000 + 50)
        self.assertEqual(self.ledger.mined_total, 50)
        self.assertEqual(POW.subsidy(b["height"]), 50)     # height 1 → 50

    def test_difficulty_stays_flat_below_retarget_window(self):
        for i in range(15):                       # 15 < RETARGET_EVERY
            self.ledger.mine_block(self.founder.sig.pub,
                                   ts=1_700_000_000 + 3 * i)
        self.assertEqual(self.ledger.blocks[-1]["difficulty"], 1)

    def test_block_commits_to_its_transactions(self):
        self.founder.mint(self.ledger, [(self.alice.address(), 40)])
        b = self.ledger.mine_block(self.founder.sig.pub, ts=1_700_000_000)
        self.assertEqual(len(b["txs"]), 1)
        self.assertEqual(b["txids"],
                         [shake(b"TX-ID", encode(TX.core(t)), outlen=8)
                          for t in b["txs"]])
        self.assertEqual(self.ledger.pending, [])

    def test_fees_paid_to_miner(self):
        # two notes so a spend ring can form (ring size ≥ 2)
        self.founder.mint(self.ledger, [(self.alice.address(), 40),
                                         (self.alice.address(), 40)])
        self.alice.send_private(self.ledger, self.bob.address(), 10, fee=2)
        self.assertEqual(self.ledger.fees_collected, 2)
        self.ledger.mine_block(self.founder.sig.pub, ts=1_700_000_000)
        # subsidy 50 + fees 2 — and fees reset + swept (§27 honest ledger)
        self.assertEqual(self.ledger.balances[self.founder.sig.pub],
                         21_000_000 - 80 + 52)
        self.assertEqual(self.ledger.fees_collected, 0)
        self.assertEqual(self.ledger.fees_swept, 2)

    def test_second_block_links_and_retargets_flats(self):
        b1 = self.ledger.mine_block(self.founder.sig.pub, ts=1_700_000_000)
        b2 = self.ledger.mine_block(self.bob.sig.pub, ts=1_700_000_016)
        self.assertEqual(b2["prev"], b1["hash"])
        self.assertEqual(self.ledger.balances[self.bob.sig.pub], 50)


class TestReceiveBlock(unittest.TestCase):
    def setUp(self):
        self.founder = Wallet("founder", seed=b"pow-recv-founder-01")
        self.alice = Wallet("alice", seed=b"pow-recv-alice-02")
        self.ledger = Ledger(self.founder.sig.pub, 21_000_000)
        self.ledger.subscribe(self.founder)
        self.ledger.subscribe(self.alice)
        self.founder.mint(self.ledger, [(self.alice.address(), 40)])
        self.now = int(time.time())

    def test_receive_valid_block(self):
        b = craft(self.ledger, list(self.ledger.pending), self.now,
                  miner=self.alice.sig.pub)
        self.ledger.receive_block(b)
        self.assertEqual(len(self.ledger.blocks), 1)
        self.assertEqual(self.ledger.pending, [])
        # alice's transparent account holds only the coinbase (the 40
        # from the mint is a confidential note, not transparent)
        self.assertEqual(self.ledger.balances[self.alice.sig.pub], 50)
        self.assertEqual(self.alice.balance(), 40)
        self.assertEqual(self.ledger.mined_total, 50)

    def test_reject_tampered_nonce_no_work(self):
        # at difficulty 1 a random nonce still meets the target half the
        # time — so this test uses a difficulty-12 ledger where a broken
        # nonce deterministically fails (and is found by search)
        hard = Ledger(self.founder.sig.pub, 21_000_000, difficulty=12)
        hard.subscribe(self.founder)
        hard.subscribe(self.alice)
        self.founder.mint(hard, [(self.alice.address(), 40)])
        b = craft(hard, list(hard.pending), self.now,
                  miner=self.alice.sig.pub)
        h = POW.pow_hash(b["prev"], b["height"], b["ts"], b["miner"],
                         b["txids"], b["nonce"] + 1)
        while POW.meets(h, 12):               # find a nonce that fails
            b["nonce"] += 1
            h = POW.pow_hash(b["prev"], b["height"], b["ts"], b["miner"],
                             b["txids"], b["nonce"] + 1)
        b["nonce"] += 1
        with self.assertRaises(ValueError) as cm:
            hard.receive_block(b)
        self.assertIn("insufficient proof of work", str(cm.exception))

    def test_reject_wrong_declared_difficulty(self):
        b = craft(self.ledger, list(self.ledger.pending), self.now,
                  miner=self.alice.sig.pub, difficulty=2)
        with self.assertRaises(ValueError) as cm:
            self.ledger.receive_block(b)
        self.assertIn("difficulty", str(cm.exception))

    def test_reject_bad_prev(self):
        b = craft(self.ledger, list(self.ledger.pending), self.now,
                  miner=self.alice.sig.pub, prev=b"\x01" * 32)
        with self.assertRaises(ValueError) as cm:
            self.ledger.receive_block(b)
        self.assertIn("prev-hash mismatch", str(cm.exception))

    def test_reject_stale_height(self):
        b = craft(self.ledger, list(self.ledger.pending), self.now,
                  miner=self.alice.sig.pub, height=5)
        with self.assertRaises(ValueError) as cm:
            self.ledger.receive_block(b)
        self.assertIn("does not extend", str(cm.exception))

    def test_reject_txid_tampering(self):
        b = craft(self.ledger, list(self.ledger.pending), self.now,
                  miner=self.alice.sig.pub)
        b["txs"] = []                          # txids no longer commit
        with self.assertRaises(ValueError) as cm:
            self.ledger.receive_block(b)
        self.assertIn("do not commit", str(cm.exception))

    def test_reject_unknown_transaction(self):
        other = Wallet("other", seed=b"pow-recv-other-03")
        self.ledger.subscribe(other)
        tx2 = self.founder.mint(self.ledger, [(other.address(), 5)])
        self.ledger.pending.remove(tx2)        # a tx this node doesn't have
        b = craft(self.ledger, [tx2], self.now, miner=self.alice.sig.pub)
        with self.assertRaises(ValueError) as cm:
            self.ledger.receive_block(b)
        self.assertIn("does not have pending", str(cm.exception))

    def test_reject_far_future_timestamp(self):
        b = craft(self.ledger, list(self.ledger.pending),
                  self.now + 7200, miner=self.alice.sig.pub)
        with self.assertRaises(ValueError) as cm:
            self.ledger.receive_block(b)
        self.assertIn("timestamp", str(cm.exception))

    def test_reject_bad_miner_account(self):
        # mine WITH the malformed miner so the PoW itself is valid — the
        # miner-shape check must be what rejects it
        b = craft(self.ledger, list(self.ledger.pending), self.now,
                  miner=b"\x01" * 8)          # not a 32-byte account
        with self.assertRaises(ValueError) as cm:
            self.ledger.receive_block(b)
        self.assertIn("bad miner account", str(cm.exception))

    def test_reject_block_replay(self):
        b = craft(self.ledger, list(self.ledger.pending), self.now,
                  miner=self.alice.sig.pub)
        self.ledger.receive_block(b)
        with self.assertRaises(ValueError) as cm:
            self.ledger.receive_block(copy.deepcopy(b))
        self.assertIn("does not extend", str(cm.exception))

    def test_pow_works_under_blake3_backend(self):
        if importlib.util.find_spec("blake3") is None:
            self.skipTest("blake3 not installed (optional backend)")
        code = ("import os; os.environ['QUANTA_HASH'] = 'blake3'; "
                "from quanta import pow as P; "
                "n, h, t = P.mine(b'\\x00' * 32, 1, 100, b'\\x01' * 32, "
                "[b'\\x02' * 8], 6); "
                "assert P.meets(h, 6), 'hash fails difficulty'; print('ok')")
        r = subprocess.run([sys.executable, "-c", code],
                           capture_output=True, text=True)
        self.assertIn("ok", r.stdout, r.stderr)


class TestMinerCLI(unittest.TestCase):
    def test_miner_cli_mines_blocks(self):
        """The one-command demo miner (python3 -m quanta.miner) runs,
        mines, pays coinbase, and says the honest things."""
        r = subprocess.run(
            [sys.executable, "-m", "quanta.miner",
             "--blocks", "2", "--difficulty", "2"],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("block   1", r.stdout)
        self.assertIn("coinbase earned", r.stdout)
        self.assertIn("Educational prototype", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
