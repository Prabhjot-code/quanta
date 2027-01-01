# Changelog

Format: one entry per version, honest about what each one closed and
what it did not. Dates are December 2026. Detail lives in DESIGN.md
(§9 limitation status, §21 aggregation tier, §26 DEX).

## v0.11.0 — proof-of-work

- **PoW blocks**: every block header (prev · height · timestamp ·
  miner · txids · nonce) must hash under the active backend with ≥
  `difficulty` leading zero bits; difficulty retargets every 16 blocks
  toward a 2s target (±2 bits/window, clamped [1, 20]).
- **Coinbase**: 50 QUA halving every 100 blocks, floored series capped
  at exactly 9,700 (test-pinned); block fees swept to the miner; the
  21M genesis is a documented pre-mine.
- **`receive_block`** validates peer blocks header-first: linkage,
  expected difficulty, one-hash work check, txid commitment, duplicate
  and unknown-tx rejection, timestamp sanity, miner shape.
- **`python3 -m quanta.miner`** — one-command demo miner; **demo5.py**
  with live retargeting and 5 rejected header attacks; `test_pow.py`
  (28 tests) + two pinned PoW KATs.
- Honest scope (§27): single-chain demo — no fork choice, reorg, block
  relay, or timestamping authority; consensus stays a mainnet-gate item.

## v0.10.0 — the confidential DEX leg

- **Two-asset notes**: `commit2(v1,v2,r) = A·r + v1·G + v2·G2` with a
  second independent generator; `prove_range2` per-bit two-asset range
  proofs with cross-coupled sum statements.
- **MINT2**: account-signed two-asset mint (asset-1 debited transparent,
  asset-2 faucet semantics — documented, §26.1).
- **SwapPool**: one rolling two-asset note holding both reserves,
  minted on-chain; single-user AMM swaps in both directions; one
  conservation OR-proof + per-input nullifier binding + two-asset
  ranges; the chain sees no amounts, no reserves, no price.
- SWAP/MINT2 in the devnet wire codec; `demo4.py` + `test_dex.py` (15).
- Honest gap (§26.2): no on-chain price check (fairness, not solvency),
  no concurrent swappers, no LP shares.

## v0.9.1 — external-audit readiness

- AUDIT.md (scope, attack-surface table, claims inventory, hard
  questions), SECURITY.md, pinned KATs, `test_audit.py` doc-drift +
  claims-matrix guards, one-command `scripts/audit.sh`; go-clatter as
  the reference audit posture.

## v0.9 — engineering fixes

- Raised demo caps (SMT depth 32, SLH leaf space 2¹³), gamma-family
  age-weighted decoys, Dandelion++ relay on the sim fabric (fluff
  attributed to fluffer, never origin), Reed–Solomon erasure-coded DA
  shares (any k of n reconstruct), BLAKE3 hash backend
  (`QUANTA_HASH=blake3`, fail-loud).

## v0.8 — constant-time triage

- Only secret-dependent timing matters (§9.7): KEM decapsulation
  branchless (`compare_digest`, `ct_select` mask selection), prover
  norm checks branchless, `test_ct.py` trace-equality guards, audit
  registry (ct_audit.py). Secret bigint arithmetic remains
  Python-timing — native core specified.

## v0.7 — devnet-0

- Multi-node testnet on the simulated fabric: independent L1 verifiers,
  stateless-key sequencer, capped faucet, snapshot/restore, partitions
  + gossip catch-up, trustless fraud challenges, rogue-cert rejection,
  explorer page.

## v0.6 — CCA-structure + operator statelessness

- KEM FO transform (re-encryption check, implicit rejection, MAC) —
  CCA-shaped; SLH-lite stateless operator signature, restart/concurrency
  safe.

## v0.5 — prod profile + trustless exits

- `prod` profile (2⁻⁶⁶ soundness error, 12-bit notes); exit
  challenges made **trustless** (SMT membership proofs against the
  anchored nullifier root) and note freshness via non-membership.

## v0.4 — bound nullifiers

- Monero-style key images with the combined balance+tag-opening+image
  Σ-OR statement over `M_comb` — closes the forged-nullifier re-spend
  inflation bug (regression-tested); exit intents bound the same way.

## v0.1–v0.3 — base protocol + two-tier architecture

- WOTS+/XMSS-lite, SIS commitments, CDS Σ-OR ring spends, range proofs,
  script-locked notes (hashlock/timelock/multisig VM), toy-LWE KEM
  note payloads; aggregation tier with batch verification and O(1)
  settlement certificates; two-phase exits with the audit-log
  condition. The historical bug list (KEM secret-space collision,
  `_ct_exceeds` residue bug, DA root, dandelion origin leak) is in
  DESIGN.md's honest log — each closed with its regression test.
