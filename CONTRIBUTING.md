# Contributing to Quanta

Quanta is an **educational prototype of a post-quantum private
smart-contract coin** — hash-based signatures, SIS commitments with
Σ-OR proofs, bound nullifiers, a script VM, an aggregation tier with
O(1) settlement, non-cooperative exits, devnet-0, and a confidential
two-asset DEX leg. It is pure Python stdlib, zero runtime dependencies.

Read `DESIGN.md` §9/§21/§26.2 first: the honest limitations list is the
project's most important document. Contributions that *shrink* that list
honestly are the most welcome ones.

## Ground rules (the project's actual standards — enforced)

1. **Every fix lands with its regression test.** If a bug was possible,
   the test that would have caught it must exist in the same change.
   Historical example: the v0.4 forged-nullifier inflation fix arrived
   with `test_forged_nullifier_respend_rejected`; the v0.10 DEX tamper
   tests build FRESH transactions (`submit=False`) so the rejection
   comes from the proof under test, not from nullifier freshness — a
   rejection for the wrong reason is a false pass.
2. **Doc drift is a CI failure.** `test_audit.py` machine-checks that
   README counts, the module map, and DESIGN.md's version header match
   the code. If you add a module/test/feature, update the docs in the
   same change or CI fails.
3. **Claims must be measured, not hand-waved.** Performance or
   soundness numbers go in with the method that produced them.
   "O(1) settlement" is stated with the measured amortization;
   soundness error is stated per profile.
4. **Toy parameters are a feature, not a bug.** Do NOT silently raise
   dimensions — the demo profile is deliberately fast, the `prod`
   profile is deliberately honest about its scale, and the KATs pin
   consensus-critical outputs. Parameter changes are design decisions
   (DESIGN.md §9a), not drive-by fixes.
5. **Fail loud.** Invalid config must abort, never fall back
   (`QUANTA_PROFILE`, `QUANTA_HASH`). New configuration follows the
   same rule.
6. **Only secret-dependent timing matters** (§9.7): verification paths
   need no constant-time guarantee; secret-touching paths must use
   `hmac.compare_digest` / branchless selection and keep their
   `test_ct.py` trace-equality guards.

## Getting started

```sh
python3 -m unittest -v test_quanta     # or any suite from README's quickstart
bash scripts/audit.sh                  # everything: all suites + demos + markers
python3 demo4.py                       # the confidential DEX demo
```

No network, no dependencies (only `blake3` is optional, for the
`QUANTA_HASH=blake3` backend).

## What contributions would actually help

From the honest lists (DESIGN.md §9.7, §9b, §21, §26.2):

- **Native constant-time core** (Rust/PyO3 + `subtle`; liboqs or
  pqcrypto crates for ML-KEM/ML-DSA/SLH-DSA — don't hand-roll the
  standardized parts) — differential-tested against this Python
  reference, byte-for-byte, pinned to the same KAT set, validated with
  dudect. This is the single highest-value contribution.
- **On-chain confidential constant-function invariant** for the swap
  pool (§26.2): committed-relation proof that reserves didn't lose to
  a bad quote — closes the fairness gap.
- **Concurrent swappers** on the rolling pool note (mempool/sequencing
  semantics), LP shares, multi-hop routing.
- **Module lattices** at NIST scale (§9b) and **64-bit confidential
  values** (per-bit sigma currently caps at ~13 bits) — research-grade.
- **Multi-input/merge/split spends** and **optimistic fraud proofs**
  (both deliberately deferred — say why you want them un-deferred).

What will NOT be accepted: parameter bumps without a design note,
"fixes" that paper over a limitation instead of documenting it, and
anything that deletes a failing test instead of passing it.

## Pull request checklist

- [ ] `bash scripts/audit.sh` is ALL GREEN locally
- [ ] New behavior has new tests (including the adversarial case)
- [ ] Docs updated in the same PR (README counts, module map, DESIGN
      honest lists, AUDIT claims matrix — `test_audit.py` enforces most)
- [ ] No new runtime dependencies (stdlib only; optional ones documented)
- [ ] Security-relevant change → also update SECURITY.md / AUDIT.md §3

Found a bug? Open an issue with the reproduction and the suite that
*should* have caught it — we treat "why didn't a test catch this" as
the first finding.
