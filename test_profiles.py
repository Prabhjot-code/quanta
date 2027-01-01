"""Parameter-profile test: QUANTA_PROFILE=prod runs the whole protocol with
production-grade soundness error (challenge space 2047^6 ≈ 2^-66) and wider
dimensions — proving the design is parameter-driven, not hard-coded.

The prod profile runs in a SUBPROCESS so it cannot pollute the demo-profile
parameters of the main test process (Python caches module constants).
"""
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

PROD_SNIPPET = r"""
import json
import time
from quanta.hashing import encode
from quanta import lattice as L
assert L.PROFILE_NAME == "prod", L.PROFILE_NAME
print(json.dumps({
    "D": L.D, "KDIM": L.KDIM, "BETA": L.BETA, "GAMMA": L.GAMMA,
    "ETA": L.ETA, "REPS": L.REPS, "RANGE_BITS": L.RANGE_BITS,
}))
# soundness error of one OR-proof: (1/(2·ETA+1))^REPS
err = (1.0 / (2 * L.ETA + 1)) ** L.REPS
assert err < 2**-60, f"soundness error too high: {err}"

from quanta.wallet import Wallet
from quanta.chain import Ledger
import copy

f = Wallet("f", seed=b"prod-seed-f"); a = Wallet("a", seed=b"prod-seed-a")
b = Wallet("b", seed=b"prod-seed-b"); c = Wallet("c", seed=b"prod-seed-c")
L1 = Ledger(f.sig.pub, 5000)
for w in (f, a, b, c):
    L1.subscribe(w)
t0 = time.perf_counter()
# 12-bit values exercise the wider range end-to-end (payload 2 bytes)
f.mint(L1, [(a.address(), 1000), (b.address(), 60), (c.address(), 50)])
mint_s = time.perf_counter() - t0
t0 = time.perf_counter()
tx = a.send_private(L1, b.address(), 300, fee=2)
spend_s = time.perf_counter() - t0
assert a.balance() == 698 and b.balance() == 360, (a.balance(), b.balance())
# forged nullifier re-spend still rejected under prod parameters
bad = copy.deepcopy(tx)
bad["nullifier"] = [(x + 7) % (1 << 61) for x in tx["nullifier"]]
try:
    L1.submit(bad)
    raise SystemExit("BUG: forged nullifier accepted at prod profile")
except ValueError:
    pass
print(json.dumps({"mint_s": round(mint_s, 2), "spend_s": round(spend_s, 2)}))
"""


class TestProdProfile(unittest.TestCase):
    def test_prod_profile_end_to_end(self):
        env = dict(os.environ, QUANTA_PROFILE="prod")
        r = subprocess.run([sys.executable, "-c", PROD_SNIPPET],
                           capture_output=True, text=True, env=env,
                           cwd=HERE, timeout=560)
        self.assertEqual(r.returncode, 0, msg=r.stderr[-2000:])
        lines = [ln for ln in r.stdout.splitlines() if ln.startswith("{")]
        params = json.loads(lines[0])
        timings = json.loads(lines[1])
        self.assertEqual(params["ETA"], 1023)
        self.assertEqual(params["REPS"], 6)
        self.assertEqual(params["D"], 32)
        self.assertEqual(params["KDIM"], 12)
        self.assertEqual(params["RANGE_BITS"], 12)   # 12-bit notes, 2-byte payloads
        # honest spend verified; timings reported for the record
        self.assertLess(timings["spend_s"], 300.0)

    def test_demo_profile_is_default(self):
        from quanta.lattice import PROFILE_NAME, ETA, REPS
        self.assertEqual(PROFILE_NAME, "demo")
        self.assertEqual((ETA, REPS), (7, 4))
        # demo soundness error ≈ (1/15)^4 ≈ 2^-14.5 (documented, honest)
        err = (1.0 / (2 * ETA + 1)) ** REPS
        self.assertAlmostEqual(err, 1.0 / 50625, places=9)


if __name__ == "__main__":
    unittest.main(verbosity=2)
