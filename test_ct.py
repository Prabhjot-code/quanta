"""Constant-time hardening: CI guard for DESIGN.md §9.7.

Enforcement is STRUCTURAL and deterministic, not statistical: Python's
interpreter noise dwarfs any timing signal, so dudect-style tests are
useless here.  Instead:

  1. source markers  — every hardened entry in quanta/ct_audit.py must
     still contain its mitigation (ct_equal / ct_select / _ct_exceeds);
     a refactor that drops one fails CI;
  2. trace equality  — executed-line traces (sys.settrace) must be
     IDENTICAL between honest and tampered inputs for the hardened
     secret-touching functions.  Same lines ⇒ same control flow ⇒ no
     branch on secret data.  The Python-feasible analog of ctgrind,
     stable in CI;
  3. behavior        — the hardened paths still behave correctly
     (roundtrip keys, implicit rejection, masking reconstruction).

The native core (Rust/PyO3 + subtle/liboqs, dudect + ctgrind) is the
specified endpoint — §9.7; this file guards the reference until then.
"""
import importlib
import inspect
import os
import subprocess
import sys
import unittest
from collections import Counter

from quanta import kem as K
from quanta.kem import KemKey, ct_equal, ct_select
from quanta.lattice import _ct_exceeds, A, matvec, small, D
from quanta.ct_audit import (
    SECRET_TOUCHING, audit_report, masked_matvec,
)

HERE = os.path.dirname(os.path.abspath(__file__))


def _resolve(path: str):
    mod, qual = path.split(":")
    obj = importlib.import_module(mod)
    for part in qual.split("."):
        obj = getattr(obj, part)
    return obj


class _LineTrace:
    """Count (function, line) events inside a target module file — the
    deterministic branch-leak oracle."""

    def __init__(self, needle: str):
        self.needle = needle            # e.g. "quanta/kem.py"
        self.counter = Counter()

    def __enter__(self):
        sys.settrace(self._tr)
        return self

    def __exit__(self, *exc):
        sys.settrace(None)
        return False

    def _tr(self, frame, event, arg):
        if event == "line" and self.needle in frame.f_code.co_filename:
            self.counter[(frame.f_code.co_name, frame.f_lineno)] += 1
        return self._tr


class TestRegistry(unittest.TestCase):
    def test_hardened_entries_keep_their_mitigations(self):
        """The CI regression guard: a hardened site that loses ct_equal /
        ct_select / _ct_exceeds fails here."""
        checked = 0
        for entry in SECRET_TOUCHING:
            if not entry.get("hardened"):
                continue
            fn = _resolve(entry["fn"])
            src = inspect.getsource(fn)
            for marker in entry["markers"]:
                self.assertIn(
                    marker, src,
                    f"{entry['fn']} lost mitigation marker '{marker}' "
                    f"(constant-time regression — see DESIGN.md §9.7)")
            checked += 1
        self.assertGreaterEqual(checked, 3)

    def test_audit_report_lists_both_sets(self):
        lines = audit_report()
        self.assertTrue(any("decapsulate" in ln for ln in lines))
        self.assertTrue(any("PUBLIC-DATA ONLY" in ln for ln in lines))
        # CLI entry point works too
        r = subprocess.run([sys.executable, "-m", "quanta.ct_audit"],
                           capture_output=True, text=True, cwd=HERE,
                           timeout=120)
        self.assertEqual(r.returncode, 0, msg=r.stderr[-500:])
        self.assertIn("KyberSlash", r.stdout)

    def test_secret_touching_set_is_small_and_specific(self):
        """Triage sanity: the yes-set must be exactly the hardened trio
        plus the documented local sites — if someone adds a new
        secret-touching function without registering it here, the count
        assertion reminds them to triage it."""
        self.assertEqual(len(SECRET_TOUCHING), 7)
        hardened = [e for e in SECRET_TOUCHING if e["hardened"]]
        self.assertEqual(len(hardened), 3)


class TestHelpers(unittest.TestCase):
    def test_ct_select_correctness(self):
        a, b = b"\x11" * 32, b"\x22" * 32
        self.assertEqual(ct_select(True, a, b), a)
        self.assertEqual(ct_select(False, a, b), b)
        self.assertEqual(ct_select(1, a, b), a)
        self.assertEqual(ct_select(0, a, b), b)
        with self.assertRaises(ValueError):
            ct_select(True, b"ab", b"abc")

    def test_ct_equal_is_compare_digest(self):
        self.assertTrue(ct_equal(b"xy" * 8, b"xy" * 8))
        self.assertFalse(ct_equal(b"xy" * 8, b"xz" * 8))
        self.assertFalse(ct_equal(b"xy" * 8, b"xy" * 7))   # public length
        self.assertIn("compare_digest", inspect.getsource(ct_equal))


class TestDecapsulation(unittest.TestCase):
    def _pair(self):
        kem = KemKey.from_seed(b"ct-audit-seed", 0)
        ct0, key = kem.encapsulate()
        bad = list(ct0)
        bad[7] = (bad[7] + 13) % K.QK
        return kem, ct0, bad, key

    def test_roundtrip_key_unchanged(self):
        kem, ct0, _bad, key = self._pair()
        self.assertEqual(kem.decapsulate(ct0), key)

    def test_branch_leak_free_by_trace(self):
        """THE guard: honest and tampered decapsulations execute the
        identical sequence of lines in kem.py — no branch on secret data."""
        kem, ct0, bad, key = self._pair()
        with _LineTrace("quanta/kem.py") as t1:
            k1 = kem.decapsulate(ct0)
        with _LineTrace("quanta/kem.py") as t2:
            k2 = kem.decapsulate(bad)
        self.assertEqual(k1, key)                 # behavior preserved
        self.assertNotEqual(k1, k2)                # rejection key differs…
        self.assertEqual(len(k1), len(k2))         # …but is indistinguishable
        self.assertGreater(len(t1.counter), 8)    # trace actually captured
        self.assertEqual(t1.counter, t2.counter)  # identical control flow

    def test_open_uses_ct_equal(self):
        src = inspect.getsource(K.open)
        self.assertIn("ct_equal", src)


class TestCtNorm(unittest.TestCase):
    def test_matches_naive(self):
        import random as _r
        from quanta.lattice import Q, vecnorm_inf
        rng = _r.Random(11)
        for _ in range(200):
            # mix of plain ints and mod-Q residues (residues near Q are
            # small NEGATIVES in disguise — the case that bit the first
            # version of _ct_exceeds)
            v = [rng.randint(-5_000_000, 5_000_000) % Q for _ in range(8)]
            bound = rng.randint(0, 6_000_000)
            naive = vecnorm_inf(v) > bound
            self.assertEqual(_ct_exceeds(v, bound), naive)

    def test_residues_representing_negatives(self):
        from quanta.lattice import Q
        # Q-3 is the residue of -3: tiny norm, must NOT exceed 5
        self.assertFalse(_ct_exceeds([Q - 3, 1, 2], 5))
        self.assertTrue(_ct_exceeds([Q - 9, 1, 2], 5))     # -9 exceeds

    def test_branch_leak_free_by_trace(self):
        """Overflow at the first entry, the last entry, a disguised
        negative, or nowhere — identical line trace (no positional
        leak), where vecnorm_inf's max() short-circuits."""
        from quanta.lattice import Q
        cases = [
            ([1, -2, 3, -4, 5], False),
            ([9, -2, 3, -4, 5], True),    # overflow at index 0
            ([1, -2, 3, -4, 9], True),    # overflow at the last index
            ([1, 2, 3, 4, 5], False),    # at the bound exactly
            ([Q - 4, 2, 3, 4, 5], False),   # negative in disguise
        ]
        counters = []
        for v, expected in cases:
            with _LineTrace("quanta/lattice.py") as t:
                got = _ct_exceeds(v, 5)
            self.assertEqual(got, expected)
            counters.append(t.counter)
        self.assertGreater(len(counters[0]), 2)
        for c in counters[1:]:
            self.assertEqual(counters[0], c)


class TestMasking(unittest.TestCase):
    def test_masked_matvec_reconstructs(self):
        v = small(D)
        self.assertEqual(masked_matvec(A, v), matvec(A, v))
        self.assertEqual(masked_matvec(A, v, shares=3), matvec(A, v))
        # single share = unmasked (the demo's degenerate case)
        self.assertEqual(masked_matvec(A, v, shares=1), matvec(A, v))


if __name__ == "__main__":
    unittest.main(verbosity=2)
