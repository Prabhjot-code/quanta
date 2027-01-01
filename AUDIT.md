# AUDIT.md — external auditor's guide to Quanta v0.11.0

**Read this first.** Quanta is an *educational research prototype* of a
post-quantum private smart-contract chain. It has **not been audited, is
not audited by this document, and must not secure value.** This document
is the map an external auditor asked to review the code should use: what
we claim, where the evidence lives, what is deliberately toy, and what we
think the hard questions are. It follows the audit posture of reference
PQ libraries (e.g. go-clatter): fail-loud configuration, pinned
known-answer vectors, claims tied to named tests, and explicit
"not formally audited" caveats instead of silent gaps.

---

## 1. Scope and ground rules

| Question | Answer |
|---|---|
| What is being reviewed? | Pure-Python reference implementation, ~5k lines, zero runtime dependencies (optional `blake3` for the BLAKE3 hash backend) |
| Threat model | Quantum adversary (Shor-capable; Grover discounted quadratically); classical network adversary; honest-but-curious operator; timing side-channels on secret-touching code |
| What is *out* of scope | Real consensus, real networking, production parameters, value at risk — none exist |
| Ground rule | **Toy parameters throughout.** Any finding of the form "parameters are too small" is *known and intended* (§9.1). The interesting findings are structural |

## 2. One-command reproduction

```
scripts/audit.sh          # all suites + all demos + transcript marker checks
```
Manual, per suite (each self-contained, no network):
```
python3 -m unittest -v test_quanta        # base protocol: 42 tests
python3 -m unittest -v test_aggregation    # aggregation tier: 24 tests
python3 -m unittest -v test_profiles       # prod-profile run: 2 tests
python3 -m unittest -v test_testnet        # devnet-0 multi-node: 11 tests
python3 -m unittest -v test_ct             # constant-time guard: 12 tests
python3 -m unittest -v test_da             # DA/dandelion/blake3: 17 tests
python3 -m unittest -v test_dex           # confidential swap pool: 15 tests
python3 -m unittest -v test_pow          # proof-of-work chain: 28 tests
python3 -m unittest -v test_audit          # THIS document's guard: 20 tests
python3 demo.py && python3 demo2.py && python3 demo3.py
```
Environment switches (all fail-loud, never silent fallbacks):
`QUANTA_PROFILE` (demo|prod), `QUANTA_HASH` (shake|blake3).

## 3. Security-critical code paths, in attack-surface order

| # | Path | What to attack | Guard tests |
|---|---|---|---|
| 1 | `lattice.py` — `prove_or`/`verify_or`/`batch_verify_or`, `M_comb` | soundness of the combined balance+binding OR-proof; batch fold (Schwartz–Zippel α); extraction soundness at toy ETA=7 | `test_forged_nullifier_respend_rejected`, `test_forged_balance_rejected`, `TestBatchVerify` |
| 2 | `kem.py` — `decapsulate`, `open` | FO re-encryption check bypass; implicit-rejection signal; MAC | `TestKem`, `test_branch_leak_free_by_trace` |
| 3 | `notes.py` — `nf_secrets`/`nullifier_tag`/`nullifier` | tag↔image linkability; k-derivation | `test_nullifier_is_bound_to_note` |
| 4 | `settlement.py` — `finalize`, `exit_note`, `challenge_exit_trustless` | stale/forked certs; exit-game races; challenge forgery | `test_exit_absorption_is_forced_not_cooperative`, `test_audit_log_detects_tampering` |
| 5 | `aggregator.py` — `seal_window`, `_state_check`, `absorb_exits` | double-spend window race; absorption evasion | `test_double_spend_within_window`, `test_exit_absorption_*` |
| 6 | `sphincs.py` / `sig.py` — signing, blob dispatch | leaf reuse; family confusion | `test_statelessness_no_counter`, `test_blob_roundtrip_and_dispatcher` |
| 7 | `nulltree.py` / `notetree.py` | proof forgery; depth-32 collision | `TestNullifierSet`, `TestNoteTree` |
| 8 | `vm.py` — `run` | script sandbox escape (stack limits, opcode surface) | `TestVM` |
| 9 | `erasure.py` | reconstruction of wrong data; root bypass | `TestErasure` |
| 10 | `net.py` / `testnet.py` | dandelion attribution; gossip replay | `TestDandelion`, `TestNetworkAttacks` |
| 12 | `pow.py` / `chain.py` — `mine`, `receive_block`, retarget | header forgery (no-work); difficulty lies; timestamp games by a miner; coinbase theft | `test_reject_tampered_nonce_no_work`, `test_reject_wrong_declared_difficulty`, `TestRetarget`, `test_first_block_mined_and_coinbase` |
| 11 | `dex.py` + `lattice.py` two-asset (`commit2`/`prove_range2`) | swap conservation forgery; forged-nullifier re-spend; range2 in the G2 slot; pool-note rolling (off-chain note spend) | `test_swap_lifecycle_and_conservation`, `test_non_conserving_swap_rejected`, `test_forged_nullifier_respend_rejected`, `test_second_swap_uses_rolled_pool_note` |

## 4. Claim inventory (what we claim, with evidence)

Every claim below is bound to a named test by `test_audit.py`
(`TestClaimsMatrix`) — if the test disappears, CI fails:

1. **Forged nullifiers cannot re-spend a note** — the combined M_comb
   statement makes a fake-nf spend unsatisfiable.
2. **Nullifiers are bound to the spent note** (Monero-style key images:
   tag opens with (k,w), image is B·k).
3. **Settlement finalization is O(1)** in window size (measured, not
   asymptotic hand-waving).
4. **Exit absorption is enforced by validity rules**, not operator
   goodwill; the audit log recomputes and detects tampering.
5. **Fraudulent exits are challenged trustlessly** by any syncing party
   (SMT membership proof against the anchored root).
6. **Decapsulation is branch-leak-free by construction** (identical
   executed-line traces for honest/tampered inputs) — the Python-feasible
   ctgrind analog.
7. **DA shares: any k of n reconstruct; tampering detected** against the
   data root.
8. **Dandelion++ fluffs attribute to the fluffer, never the origin.**
9. **The protocol runs end-to-end on BLAKE3** (hash agility is real).
10. **Prod profile: 2⁻⁶⁶ soundness error, 12-bit notes, full protocol.**
11. **Two-asset swaps conserve** — one conservation OR-proof pins both
    asset flows of a swap (fill + change + rolled pool note).
12. **The DEX pool's note is real** — minted on-chain, and swap N+1
    spends exactly the pool note swap N created (rolling-note guard).
13. **Swap forged-nullifier re-spends are rejected** — per-input
    binding, the v0.4 construction carried to the two-asset path.
14. **Corrupted binding proofs are rejected by the binding check itself**
    (fresh tx, one z-element tampered, sighash untouched).
15. **SWAP/MINT2 serialize through the devnet wire codec** (roundtrip
    byte-identical — the DEX is devnet-transportable).
16. **Every block carries real proof-of-work at the expected
    difficulty** — received headers are verified in one hash; no-work,
    wrong-parent, txid-tampered, replayed, and difficulty-lying blocks
    are all rejected (test_pow.py, 27 tests).
17. **Coinbase economics are enforced**: halving subsidy capped at
    9,700 QUA (test-pinned series), swept fees paid to the block's
    miner, retargeting raises/lowers difficulty toward the target
    block time.

## 5. Known limitations — the honest list (start here)

Fully maintained in DESIGN.md §9/§21/§9b. Summary for triage:

**Cannot be fixed in this medium (Python):** secret-dependent bigint
timing (§9.7 — hardened branchless at the branch level; arithmetic needs
a native core; `test_ct.py` guards what's hardenable).

**Needs research-grade work:** NIST-scale module lattices (§9b);
64-bit confidential values at soundness (per-bit sigma caps at ~13 bits —
§9b has the arithmetic); zk operator mode (STARK prover).

**Needs production engineering:** BFT consensus, real transports,
DA market, sequencer rotation, formal audits (§24 gates).

**Accepted demo-scale bounds (documented):** SMT depth 32, SLH leaf space
2¹³, gamma decoy parameters *plausible-not-fitted*, erasure-only DA
(no Byzantine correction — root-check detects, not corrects).

## 6. Questions we would ask an auditor (self-identified hard spots)

1. Is the CDS OR-proof over `M_comb` sound *as implemented* —
   specifically, does the forced-challenge construction leak the real
   branch via transcript statistics at ETA=7/REPS=4, beyond the
   documented 1/50625 soundness error?
2. Two-asset statements (§26): range2's sum proofs are cross-coupled (v1's bit-sum proven over M_val2 carrying v2, and vice versa) — is the coupling airtight against a (v1', v2') substitution with the same commitment? And is swap conservation (2 named inputs, no ring) genuinely sound *as separate* per-input binding proofs, given the no-ring justification in §26.1?
3. Batch verification: the α-coefficients derive from a transcript hash
   over public data — is the fold's grouping by statement matrix
   exploitable by a prover choosing proof shapes?
4. Exit game: is there a race where an exitant files an intent, spends on
   L2, and relies on the one-window challenge delay missing?  (We
   believe the L2 nullifier-set SMT root anchors early enough — verify.)
5. FO transform: decapsulation has *exact* correctness (no failure
   probability at these parameters) — does any re-encryption-check
   distinguisher survive the branchless select?
6. SLH-lite: is the FORS→WOTS→top-tree composition's birthday bound
   (2¹³ leaves) the only bound, or does the digest-reuse of
   `_top_leaf_index` add structure?

## 7. Pinned known-answer vectors

`test_audit.py::TestKATs` pins deterministic outputs (SHAKE, canonical
encoding, commitments, tags/images, XMSS/SLH signature digests, erasure
roots, sighash, tree roots). **A diff in these vectors is a finding**:
hash-affecting changes are consensus-critical and must be versioned as
such. Reproduce with `python3 -m unittest test_audit -v`.

## 8. External-validation plan (go-clatter as the reference pattern)

The reference library validates itself against an independent
implementation (Rust Clatter, byte-for-byte) plus 1,260 NIST ACVP
vectors. Quanta's equivalent commitments, stated precisely:

- **Now:** the Python reference is the single implementation; KATs pin
  *internal* determinism only. No ACVP vectors apply (parameters are
  non-standard by design — toy).
- **Native core (§9.7 spec):** differential-test the Rust/C core against
  this Python reference on random inputs, byte-for-byte, and pin both to
  the same KAT set. **go-clatter is the named Go-side reference for
  standards primitives** (ML-KEM/ML-DSA/SLH-DSA + BLAKE3) when the
  production swap lands — its byte-for-byte interop methodology is the
  template. Honest status: no Go/Rust toolchain exists in this
  environment; the contract (same vectors, independent implementation)
  is specified here so the harness is reviewable before it exists.
- **Interop caveat:** Quanta's toy parameters are deliberately
  non-standard, so no external library can cross-validate the *toy*
  layer; the seam that will be validated is the standardized one
  (§9.7 native core, §9b module lattices).

## 9. Reporting

See SECURITY.md. Short version: open an issue/PR with reproduction steps;
no coordinated-disclosure timeline is promised for a prototype, but fixes
land in the same repo with tests that would have caught the finding
(this is the project's actual standard — every historical fix in the
honest-log arrived with its own regression test).
