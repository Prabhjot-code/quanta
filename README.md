# Quanta — a post-quantum private smart-contract coin (prototype)

A working, dependency-free (pure Python stdlib) demonstration chain where
**every** cryptographic assumption survives a quantum computer, organized
in two tiers:

- **Signatures** — hash-based (WOTS+ / Merkle, the XMSS/SLH-DSA family):
  Grover is the only attack, so 256-bit Keccak keeps ≥128-bit security.
- **Amounts** — hidden in Ajtai (SIS/lattice) commitments, which are
  *homomorphic*: the network verifies `value − outputs − fee ≡ 0` with a
  zero-knowledge sigma OR-proof over a spend ring, learning neither the
  amount nor the sender nor which ring member was spent.
- **Bound nullifiers** — every note carries an SIS tag `T = A·k + w·G`;
  a spend publishes the key image `nf = B·k`, and ONE combined OR-proof
  covers balance + tag-opening + image for the same ring member. A forged
  nullifier (unrelated to the spent note) is unsatisfiable — the
  re-spend-with-fake-nf inflation bug is closed and tested. A `prod`
  profile (`QUANTA_PROFILE=prod`) runs the whole protocol with
  **2⁻⁶⁶ soundness error** per proof.
- **Recipients** — notes are delivered inside transactions encrypted with a
  toy-LWE public key (Kyber's hardness family); wallets scan every output
  Monero-style with a rotating window of addresses.
- **Smart contracts** — script-locked notes (P2SH-style) executed by a small
  stack VM: hashlocks (HTLCs), timelocks, 2-of-2 multisig — while the
  note's value stays confidential.
- **Aggregation tier** — N private transactions per window are verified
  once by an operator (every sigma statement folded into ONE batched
  linear equation) and settled with a single ~5 KB certificate: L1
  finalization is **O(1) — one hash-based signature and two roots —
  measured 0.4 ms regardless of window size (879× amortization at
  N=100)**.
- **Non-cooperative exits** — users escape a misbehaving operator via a
  two-phase exit (intent → one-window challenge period → fold). L1 itself
  folds exit nullifiers into the anchored state root, and the next
  certificate is **invalid unless the operator absorbed them** —
  cooperation replaced by a validity rule, with a public exit audit log
  anyone can recompute. Fraudulent exits (note already spent on L2) are
  challenged **trustlessly by any party** with an SMT membership proof
  against the anchored nullifier-set root; users verify note freshness
  ("not yet spent on L2") with non-membership proofs.
- **devnet-0 testnet** — a multi-node testnet on a simulated P2P fabric:
  3 independent L1 verifiers (all converge on every anchored root), a
  stateless-key sequencer, a capped faucet, wallets that rebuild their
  pool + commitment tree purely from broadcast data, trustless fraud
  challenges by an independent sync node, rogue-certificate rejection,
  partition/heal/gossip catch-up, snapshot-restore-restart, and a static
  self-contained explorer page — with optional **Dandelion++ relay**
  (stem/fluff; observers attribute the fluffer, never the origin) and
  **DA-market mode** (window data as Reed–Solomon shares; any k of n
  reconstructs; tamper detected against the data root).
- **Hash agility** — the whole system runs on SHAKE256 by default, or
  BLAKE3 (`QUANTA_HASH=blake3`, Alephium's PoW family) — a
  consensus-critical loud-fail switch, never a silent fallback.
- **Gamma-family decoys** — ring decoys follow a parameterized
  spend-age gamma (plausible parameters, not fitted — no real chain
  data exists in a demo).
- **Proof-of-work (v0.11)** — every block header is mined: the hash of
  (prev · height · timestamp · miner · txids · nonce) must meet the
  current difficulty (leading zero bits, retargeting toward a target
  block time), coinbase pays subsidy (halving schedule, capped at
  9,700 QUA — the 21M genesis is a documented pre-mine) plus swept fees
  to the miner, and received blocks are validated header-first
  (difficulty lies, no-work, wrong parents, txid tampering, replays
  all rejected). `python3 -m quanta.miner` mines demo blocks in one
  command. Honest scope: single-chain demo — no fork choice, reorg,
  or relay (§27); real consensus stays a mainnet-gate item.
- **Confidential DEX (v0.10)** — two-asset notes (`C = A·r + v1·G +
  v2·G2`, both amounts hidden) and a constant-product **swap pool**
  whose single rolling note holds both reserves privately: a swap spends
  the user's note + the pool note, proves ONE two-asset conservation
  equation + per-input nullifier binding + per-output two-asset range
  proofs, and the chain never sees an amount or the reserves — only
  commitments and the pool note rolling forward.

## Quickstart

```bash
python3 -m unittest -v test_quanta        # base protocol: 42 tests
python3 -m unittest -v test_aggregation   # aggregation tier: 24 tests
python3 -m unittest -v test_profiles      # prod profile (2^-66 soundness): 2 tests
python3 -m unittest -v test_testnet       # devnet-0 multi-node testnet: 11 tests
python3 -m unittest -v test_ct            # constant-time guard: 12 tests
python3 -m unittest -v test_da            # v0.9: DA, dandelion, blake3, caps: 17 tests
python3 -m unittest -v test_dex           # v0.10: confidential swap pool: 15 tests
python3 -m unittest -v test_pow          # v0.11: proof-of-work chain: 28 tests
python3 -m unittest -v test_audit         # audit-readiness guard: 20 tests
python3 -m quanta.miner                   # or just… mine: PoW demo chain
python3 demo.py                           # base economy walkthrough (~2 s)
python3 demo2.py                          # two-tier amortization demo (~50 s)
python3 demo3.py                          # devnet-0 testnet run (~30 s)
```

`demo.py` runs genesis → confidential mints → ring-anonymous private payment
→ HTLC redemption by preimage → timelock → 2-of-2 multisig → attacks (all
rejected) → conservation audit.

`demo2.py` runs the two-tier economy: deposit → 135-note mint → scaling
windows of 5/25/100 private spends with measured amortization → data
availability accounting → the non-cooperative exit hatch (fraudulent
exit challenged and voided; forced absorption demonstrated — an
un-absorbing operator's certificate is *rejected*; audit-log recompute
passes) → replay / forged-certificate / tampered-tx attacks rejected.
Transcripts: `demo_output.txt`, `demo2_output.txt`.

## What the network sees vs. what participants know

| Field | Network view | Participants |
|---|---|---|
| Amount | commitment + range proof (0–255) | sender & recipient decrypt |
| Sender | anonymous inside a ring of N commitments | sender knows |
| Recipient | rotating LWE public key, one-time-ish | recipient decrypts payload |
| Spent-ness | nullifier (not linked to the note) | spender knows |
| Contract | hash of script until redemption | redeemer provides script |
| Whole window | ONE certificate (roots + operator signature) | aggregator knows the txs |

## ⚠️ Security status

**Educational prototype. Unaudited. Do not secure value with this code.**
See `DESIGN.md §9` (base protocol) and `§21` (aggregation tier) for the
complete honest lists: demo-profile lattice dimensions (prod profile
fixes the soundness error at 2⁻⁶⁶ and widens notes to 12 bits, but
dimensions stay demonstration-scale), trusted-operator mode (no fraud
proofs or STARK recursion yet), an operator-attested nullifier-SMT root —
though its membership/non-membership proofs make challenges and freshness
trustless — a toy-parametered (though FO/CCA-structured) KEM, a demo-scale
stateless operator signature (leaf space 2^12 — restart-safe but bounded to
~2^6 signatures per key), and a KEM whose original 625-value secret space
actually produced a cross-wallet key collision during development (fixed,
documented — §21.7). Nullifier binding, soundness error, trustless
challenge/freshness proofs, CCA structure, and operator statelessness are
**closed as of v0.4–v0.6** (§3.4, §9a, §9.5–9.6, §19). Secret-dependent
timing is triaged (§9.7): the KEM decapsulation and prover norm sites are
hardened branchless with CI guard tests, but secret bigint arithmetic
remains Python-timing — the fix is a native core (specified, §9.7).

## Module map

```
quanta/hashing.py    SHAKE256 + domain separation + canonical encoding
quanta/wots.py       WOTS+ one-time signatures
quanta/merkle.py     Merkle trees
quanta/sig.py        XMSS-lite account signatures (stateful, leaf-fresh)
quanta/sphincs.py    SLH-lite STATELESS signatures (operator key, FIPS-205 family)
quanta/lattice.py    SIS commitments · Σ-OR proofs · range proofs · batch verification
quanta/kem.py        toy-LWE PKE for note payload delivery
quanta/notes.py      note model: commitments, nullifiers, payloads
quanta/vm.py         stack VM: PUSH/DUP/SHAKE/EQUAL/CHECKSIG/IF…/HEIGHT…
quanta/tx.py         transaction structures + shared statement builders
quanta/chain.py      Ledger: pool, nullifiers, validation, blocks
quanta/wallet.py     keys, scanning, tx construction
quanta/dex.py        two-asset confidential swap pool (v0.10 DEX leg)
quanta/pow.py        proof-of-work: header hash, difficulty, retarget, subsidy
quanta/miner.py      the demo miner (python3 -m quanta.miner)
quanta/notetree.py   incremental note-commitment tree (witnesses for exits)
quanta/nulltree.py   nullifier SMT — membership + non-membership proofs
quanta/aggregator.py the aggregation tier: queue → batch-verify → certify
quanta/settlement.py O(1) certificate verifier + exit hatch + refuge pool
quanta/net.py        simulated P2P fabric: latency, drops, partitions, gossip
quanta/testnet.py    devnet-0: multi-node testnet, faucet, snapshot, explorer
quanta/ct_audit.py    side-channel triage registry + masking demo (CI-checked)
quanta/erasure.py     Reed–Solomon DA shares — any k of n reconstruct
```

## External audit readiness

**AUDIT.md** is the auditor's entry point: scope, security-critical code
paths ranked by attack surface, the claim inventory with named test
evidence, the known-limitations triage, pinned KAT vectors, and
self-identified hard questions. **SECURITY.md** covers reporting and the
threat model's edges. **`scripts/audit.sh`** reproduces everything
(all suites + all demos + transcript markers) in one command.
`test_audit.py` machine-checks audit readiness: claims↔tests, doc drift
(version, counts, module map), module coverage, and fail-loud config
guards — mirroring the audit posture of reference PQ libraries such as
[go-clatter](https://github.com/shurlinet/go-clatter) (fail-closed
config, pinned vectors, explicit no-formal-audit caveats).

The design rationale, privacy analysis, prior-art comparison, trust modes,
the devnet-0 testnet stage and the mainnet gate checklist are in
**`DESIGN.md`** (Part I: base protocol; Part II: aggregation tier with
measured results; §24: testnet).

## License & contributing

MIT — see `LICENSE` (note the appended caveat: educational prototype,
toy parameters, do not secure value). `CONTRIBUTING.md` codifies the
project's actual standards: every fix lands with its regression test,
doc drift fails CI, measured claims only, toy parameters by design.
`CHANGELOG.md` tracks what each version closed and what it did not.
