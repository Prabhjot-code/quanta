"""External-audit readiness guard (v0.11.0): machine-checkable claims.

Mirrors the audit posture of reference PQ libraries (go-clatter):
  * KATs        — pinned deterministic vectors an auditor reproduces
                  byte-for-byte (consensus-critical stability)
  * claims      — every security claim in the docs maps to a NAMED test
                  that must exist in the repo
  * doc drift   — README/DESIGN version + test counts + module map must
                  match the actual code (auditors hate stale docs)
  * coverage    — every quanta module is exercised by at least one test
  * fail-loud   — invalid config ABORTS, never silently falls back

Run:  python3 -m unittest -v test_audit
"""
import hashlib
import os
import re
import subprocess
import sys
import unittest

import quanta
from quanta import pow as POW
from quanta.hashing import shake, encode
from quanta.lattice import commit, D
from quanta.notes import nullifier, nullifier_tag
from quanta import sig as xsig, sphincs, erasure
from quanta.aggregator import cert_sighash
from quanta.notetree import empty_root
from quanta.nulltree import EMPTY as SMT_EMPTY
from quanta.vm import vm_hash, script_hash

HERE = os.path.dirname(os.path.abspath(__file__))
SUITES = ["test_quanta", "test_aggregation", "test_profiles",
          "test_testnet", "test_ct", "test_da", "test_dex", "test_pow",
          "test_audit"]

# ---------------------------------------------------------------------------
# 1. Known-answer tests — pinned deterministic outputs (demo profile)
# ---------------------------------------------------------------------------

_KAT_R = ([2, -1, 3, 0, 4, -4, 1, -2, 3, 2, -3, 1, 0, 2, -1, 1]
          + [0] * (D - 16))[:D]


class TestKATs(unittest.TestCase):
    """Pinned vectors.  If ANY of these changes, consensus-relevant code
    changed: an auditor (or CI) treats a diff here as a finding, not noise."""

    def test_shake(self):
        self.assertEqual(
            shake(b"KAT-1", b"alpha", b"beta", outlen=32).hex(),
            "518e568bae79b1c99b9a7e9abc43089d6a09b09829a41c8f19bff999debd7ccd")

    def test_canonical_encoding(self):
        self.assertEqual(
            encode([1, b"x", [2, 3], None]).hex(),
            "030400000001010000000000000002010000007803020000000102000000"
            "0000000001030000000000000004")

    def test_pow_header_hash(self):
        self.assertEqual(
            POW.pow_hash(b"\x00" * 32, 1, 1_700_000_000,
                         b"\x01" * 32, [b"\x02" * 8], 0).hex(),
            "944520e9e0dd9c035d0011a8b9883617203f9ecf6efab84e17c3a459bd8e0089")

    def test_pow_mining_deterministic(self):
        nonce, digest, tries = POW.mine(b"\x00" * 32, 1, 1_700_000_000,
                                        b"\x01" * 32, [b"\x02" * 8], 8)
        self.assertEqual((nonce, digest.hex(), tries),
                         (52, "0099afac96c2278d9b85b665b65bf17e047b3fb8b511b56"
                          "fa4ea6bee0bb55042", 53))

    def test_commitment(self):
        self.assertEqual(
            [str(x) for x in commit(77, _KAT_R)],
            ["1174807670516385624", "1140127859756178526",
             "1606575786604731790", "1112146390838928214",
             "1252546147607045040"])

    def test_nullifier_tag_and_image(self):
        self.assertEqual(
            [str(x) for x in nullifier_tag(b"K" * 32)],
            ["403292261931290075", "1778201426558957566",
             "315778287023761994", "390843514793344378",
             "82069648166057460"])
        self.assertEqual(
            [str(x) for x in nullifier(b"K" * 32)],
            ["502700237051058084", "1562265793634174401",
             "1566416113706397750", "467249955421032624",
             "1907348326509769231"])

    def test_xmss_deterministic(self):
        kp = xsig.SigKeyPair(b"kat-xmss-seed-01", height=8)
        self.assertEqual(kp.pub.hex(),
                         "ed34b2402cfe00e30838c3657f65830252575613e11ee5c1"
                         "41596826d2e99b62")
        blob = xsig.sig_to_blob(kp.sign(b"kat message"))
        self.assertEqual(hashlib.sha256(blob).hexdigest(),
                         "a5d8adb8f984a6049503bde4198b6f2da6804e1c17abc4c0"
                         "9ed8ed7238930202")
        self.assertTrue(xsig.verify_blob(kp.pub, b"kat message", blob))

    def test_slh_deterministic(self):
        kp = sphincs.SLHKeyPair(b"kat-slh-seed-01")
        self.assertEqual(kp.pub.hex(),
                         "5cace9adf4c02ce32522d7cfc00219b47e0a1278a17a1a81"
                         "659cf48265889646")
        blob = sphincs.sig_to_blob(kp.sign(b"kat message"))
        self.assertEqual(hashlib.sha256(blob).hexdigest(),
                         "3ed64cc00da19f5bc246f9f7c6880416b321de04269a0da3"
                         "2682dec258980377")
        self.assertTrue(sphincs.verify_blob(kp.pub, b"kat message", blob))

    def test_erasure_root(self):
        _shares, root = erasure.encode(b"KAT-DATA-" * 20, 3, 5)
        self.assertEqual(root.hex(),
                         "d6c3ab87786285d26e6d6881a21ca594a397973a6e044dd3"
                         "b4612f353dbf8a55")

    def test_certificate_sighash(self):
        core = [b"CERT", 2, b"\x00" * 32, [b"\x11" * 32] * 3,
                [b"\x22" * 32] * 3, b"\x33" * 32, 0, 0, 0, 0]
        self.assertEqual(cert_sighash(core).hex(),
                         "b084b7dd49eb3e4582965755ffed309fdb93057002a00cd2"
                         "744385b9b102a65a")

    def test_vm_hashes(self):
        self.assertEqual(vm_hash(b"kat").hex(),
                         "f912b2ee1e47114ca6f3f83badb05d113a7b887e488fefb"
                         "be3df85439624d42d")
        self.assertEqual(script_hash(b"\x01\x00\x02").hex(),
                         "19d550b98041d9cc82a4b3413988d0b01029290c517bf9d3"
                         "525d6da06e5a19a1")

    def test_empty_tree_roots(self):
        self.assertEqual(empty_root(16).hex(),
                         "bb3067e7de07cc4a4685692c3f6faf7065754019d4578926"
                         "b455b94235eef4ce")
        self.assertEqual(SMT_EMPTY[32].hex(),
                         "730b03da836b905169b5aafb87da4f64bf18a6afd7e45a1e"
                         "c3fd0d1be83cd6ac")


# ---------------------------------------------------------------------------
# 2. Claims matrix — every doc claim maps to a named test that exists
# ---------------------------------------------------------------------------

CLAIMS = [
    ("forged nullifier cannot re-spend a note",
     "test_quanta.py", "test_forged_nullifier_respend_rejected"),
    ("nullifier is bound to the spent note (nf = B·k, tag opens)",
     "test_quanta.py", "test_nullifier_is_bound_to_note"),
    ("tampered transactions rejected",
     "test_quanta.py", "test_tampered_tx_rejected"),
    ("double spends rejected",
     "test_quanta.py", "test_double_spend_rejected"),
    ("KEM decapsulation is branch-leak-free (trace equality)",
     "test_ct.py", "test_branch_leak_free_by_trace"),
    ("hardened sites keep their constant-time mitigations",
     "test_ct.py", "test_hardened_entries_keep_their_mitigations"),
    ("exit absorption is forced, not cooperative",
     "test_aggregation.py", "test_exit_absorption_is_forced_not_cooperative"),
    ("audit log tampering is detected",
     "test_aggregation.py", "test_audit_log_detects_tampering"),
    ("fraudulent exits challenged trustlessly by any party",
     "test_aggregation.py", "test_fraudulent_exit_is_challenged"),
    ("finalize cost is O(1) in window size",
     "test_aggregation.py", "test_finalize_is_o1"),
    ("prod profile runs end-to-end at 2^-66 soundness, 12-bit notes",
     "test_profiles.py", "test_prod_profile_end_to_end"),
    ("nodes converge; forged certs rejected; partition catch-up",
     "test_testnet.py", "test_forged_cert_rejected_by_every_node"),
    ("snapshot/restore continues the chain",
     "test_testnet.py", "test_snapshot_restore_and_continue"),
    ("any k of n DA shares reconstruct; tamper detected",
     "test_da.py", "test_any_k_of_n_reconstructs"),
    ("dandelion fluff is attributed to the fluffer, never origin",
     "test_da.py", "test_fluff_reveals_fluffer_not_origin"),
    ("the whole protocol runs on BLAKE3",
     "test_da.py", "test_blake3_runs_full_protocol"),
    ("age-weighted decoys favor young notes",
     "test_aggregation.py", "test_young_notes_chosen_more_often"),
    ("HTLC atomic swap: shared-preimage claim + timeout refund",
     "test_quanta.py", "test_confidential_atomic_swap"),
    ("two-asset swaps conserve: user fill + change + rolled pool note",
     "test_dex.py", "test_swap_lifecycle_and_conservation"),
    ("non-conserving swap (tampered output cm) rejected",
     "test_dex.py", "test_non_conserving_swap_rejected"),
    ("swap forged-nullifier re-spend rejected (per-input binding)",
     "test_dex.py", "test_forged_nullifier_respend_rejected"),
    ("the pool rolls: swap N+1 spends exactly swap N's pool output",
     "test_dex.py", "test_second_swap_uses_rolled_pool_note"),
    ("corrupted per-input binding proof rejected by the binding check",
     "test_dex.py", "test_corrupted_binding_proof_rejected"),
    ("SWAP/MINT2 serialize through the devnet wire codec (roundtrip)",
     "test_dex.py", "test_swap_and_mint2_wire_roundtrip"),
    ("every block carries real proof-of-work at the expected difficulty",
     "test_pow.py", "test_first_block_mined_and_coinbase"),
    ("difficulty retargets toward the target block time (up and down)",
     "test_pow.py", "test_fast_blocks_harder"),
    ("coinbase pays subsidy + swept fees to the block's miner",
     "test_pow.py", "test_fees_paid_to_miner"),
    ("no-work / tampered headers rejected on receive",
     "test_pow.py", "test_reject_tampered_nonce_no_work"),
    ("replayed blocks and wrong-parent blocks rejected",
     "test_pow.py", "test_reject_block_replay"),
    ("PoW runs under the BLAKE3 backend too (hash agility is total)",
     "test_pow.py", "test_pow_works_under_blake3_backend"),
]


class TestClaimsMatrix(unittest.TestCase):
    def test_every_claim_has_a_test(self):
        missing = []
        for claim, fname, tname in CLAIMS:
            path = os.path.join(HERE, fname)
            src = open(path).read() if os.path.exists(path) else ""
            if f"def {tname}(" not in src:
                missing.append(f"{claim!r} → {fname}:{tname}")
        self.assertEqual(missing, [],
                         "claims without backing tests:\n  " +
                         "\n  ".join(missing))

    def test_claims_matrix_is_sized(self):
        """If you add a security claim to the docs, add it here — the
        count assertion makes a silent shrink visible in review."""
        self.assertGreaterEqual(len(CLAIMS), 30)


# ---------------------------------------------------------------------------
# 3. Doc drift guards
# ---------------------------------------------------------------------------

def _count_tests(fname):
    path = os.path.join(HERE, fname + ".py")
    return open(path).read().count("def test_")


class TestDocDrift(unittest.TestCase):
    def test_version_consistency(self):
        design = open(os.path.join(HERE, "DESIGN.md")).read()
        m = re.search(r"·\s*v(\d+\.\d+(?:\.\d+)?)\s*·", design)
        self.assertIsNotNone(m, "DESIGN.md version header missing")
        self.assertEqual(m.group(1), quanta.__version__,
                         "DESIGN.md version != quanta.__version__ — update both")

    def test_readme_test_counts_match_reality(self):
        readme = open(os.path.join(HERE, "README.md")).read()
        stated = dict(re.findall(
            r"python3 -m unittest -v (\w+)\s*#\s*.*?(\d+) tests", readme))
        for suite in SUITES[:-1]:            # test_audit itself excluded
            actual = _count_tests(suite)
            got = stated.get(suite)
            self.assertEqual(
                str(actual), got,
                f"README says {suite} has {got} tests; it has {actual} — "
                f"stale docs are audit findings")

    def test_readme_module_map_matches_files(self):
        readme = open(os.path.join(HERE, "README.md")).read()
        listed = set(re.findall(r"quanta/(\w+\.py)", readme))
        actual = {f for f in os.listdir(os.path.join(HERE, "quanta"))
                  if f.endswith(".py") and f != "__init__.py"}
        self.assertEqual(listed, actual,
                         f"module map drift: README↛code = {listed ^ actual}")

    def test_audit_docs_exist_and_linked(self):
        for doc in ("AUDIT.md", "SECURITY.md"):
            self.assertTrue(os.path.exists(os.path.join(HERE, doc)),
                            f"{doc} missing — audit-readiness artifact")
        readme = open(os.path.join(HERE, "README.md")).read()
        self.assertIn("AUDIT.md", readme)
        self.assertIn("SECURITY.md", readme)
        self.assertTrue(os.path.exists(
            os.path.join(HERE, "scripts", "audit.sh")),
            "scripts/audit.sh missing — one-command reproduction")


# ---------------------------------------------------------------------------
# 4. Module coverage — every quanta module exercised by some test
# ---------------------------------------------------------------------------

class TestCoverage(unittest.TestCase):
    def test_every_module_is_tested(self):
        modules = sorted(f[:-3] for f in
                         os.listdir(os.path.join(HERE, "quanta"))
                         if f.endswith(".py") and f != "__init__.py")
        test_src = ""
        for fname in os.listdir(HERE):
            if fname.startswith("test_") and fname.endswith(".py"):
                test_src += open(os.path.join(HERE, fname)).read()
        untested = [m for m in modules
                   if f"quanta.{m}" not in test_src
                   and f"quanta import {m}" not in test_src
                   and f"from .{m}" not in test_src]
        self.assertEqual(untested, [],
                         f"modules never imported by any test: {untested}")


# ---------------------------------------------------------------------------
# 5. Fail-loud configuration (à la go-clatter's fail-closed guards)
# ---------------------------------------------------------------------------

class TestFailLoudConfig(unittest.TestCase):
    def test_invalid_profile_aborts(self):
        env = dict(os.environ, QUANTA_PROFILE="gibberish")
        r = subprocess.run([sys.executable, "-c", "import quanta.lattice"],
                           capture_output=True, text=True, env=env,
                           timeout=60, cwd=HERE)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refusing to guess", r.stderr)

    def test_invalid_hash_backend_aborts(self):
        env = dict(os.environ, QUANTA_HASH="sha256")
        r = subprocess.run([sys.executable, "-c", "import quanta.hashing"],
                           capture_output=True, text=True, env=env,
                           timeout=60, cwd=HERE)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refusing to guess", r.stderr)

    def test_missing_blake3_fails_loudly(self):
        """No silent fallback when the blake3 package is absent (-S drops
        site-packages, so the import genuinely fails even though blake3
        may be installed for the normal environment)."""
        env = dict(os.environ, QUANTA_HASH="blake3")
        r = subprocess.run([sys.executable, "-S", "-c",
                            "import quanta.hashing"],
                           capture_output=True, text=True, env=env,
                           timeout=60, cwd=HERE)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refusing to silently fall back", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
