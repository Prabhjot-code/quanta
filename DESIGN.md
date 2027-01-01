# Quanta — a post-quantum private smart-contract coin

**Design document for the reference prototype** · v0.11.0 · December 2026

*Part I* (§1–§12) is the base protocol: PQ signatures, private notes,
smart-contract scripts, all validated by a single ledger.
*Part II* (§13 onward) is the aggregation tier — the two-tier architecture
that keeps settlement O(1) per window despite post-quantum proofs being
10–100× heavier than their pre-quantum equivalents — with measured results
from the prototype (`demo2.py`).

Quanta is a design + working prototype of a cryptocurrency that answers three
questions at once:

1. **Post-quantum** — every hardness assumption is one Shor's algorithm cannot
   break: hash functions, lattices (SIS/LWE). No elliptic curves, no RSA, no
   discrete logs anywhere.
2. **Private** — amounts are hidden by homomorphic lattice commitments with
   zero-knowledge range and balance proofs; senders hide in spend-rings;
   recipients receive notes through LWE-encrypted payloads; spent-ness is
   tracked by nullifiers that do not identify the spent note.
3. **Smart contracts** — notes are programmable: script-locked (P2SH-style)
   notes with a stack VM give hashlocks (HTLCs), timelocks, N-of-N multisig
   and arbitrary predicates, *while amounts stay confidential*.

The prototype (`quanta/`, pure Python stdlib, ~2,000 lines) implements every
mechanism end-to-end with toy parameters; §9 lists exactly what is real, what
is simplified, and what must change before anything real is at stake.

---

## 1. Goals and threat model

**Adversary**: a quantum computer capable of running Shor's algorithm (breaks
integer factorization and discrete logs — ECDSA, Schnorr, ECDH-based stealth
addresses, RSA) and Grover's algorithm (quadratic speedup against symmetric
primitives). Classic blockchains lose every signature, every key exchange and
every Pedersen commitment on that day; privacy collapses along with the money.

| Primitive family | Classical chain | Quantum attack | Quanta's answer |
|---|---|---|---|
| Signatures | ECDSA/Schnorr | **Shor: total break** | hash-based (XMSS/SLH family) |
| Commitments | Pedersen (ECC) | **Shor: total break** | Ajtai/SIS (lattice) |
| Key exchange | ECDH (stealth addresses) | **Shor: total break** | LWE / ML-KEM |
| Hashes | SHA-2/Keccak | Grover: √ speedup | SHAKE256 (256-bit) → ≥128-bit PQ security |
| SNARKs | pairing-based | **Shor** | σ-protocols / STARKs (hash-based) |

**Security goals** (for the prototype: demonstrated; for production: aspired):
soundness of all ledger transitions, balance conservation, double-spend
protection, sender anonymity within a ring, amount confidentiality,
recipient unlinkability, script authorization, and censorship-resistant
validation with no trusted setup.

## 2. Architecture

```
                TRANSPARENT LAYER                │   SHIELDED LAYER
 ┌─────────────────────────────────────────────┐ │ ┌──────────────────────────────────┐
 │ accounts: XMSS Merkle roots (hash-based)    │ │  notes:  C = A·r + v·G (SIS)      │
 │ balances: public integers                    │ │          nullifier = H(nf_seed)   │
 │ genesis supply 21,000,000 QUA                 │ │          payload  = LWE(v,r,nf)  │
 └─────────────────────────────────────────────┘ │ └──────────────────────────────────┘
        │ MINT (signed, total public + proven)    │        SPEND (ring, ZK OR-proof)
        │                    └───────────────────┼──────── SCRIPT_SPEND (VM predicate)
                                                   ┌──────────────────────────────────┐
                                                   │ note pool: all commitments ever   │
                                                   │ nullifier set: spent-ness only   │
                                                   └──────────────────────────────────┘
```

- **Transparent layer** exists only to get coins *into* the shielded pool
  (mint) — the analogue of Zcash t-addresses. Accounts are XMSS Merkle roots;
  balances are public.
- **Shielded layer** is where the economy lives: notes (the private UTXO
  analogue), a global commitment pool, and nullifiers.
- **Smart contracts** are predicates attached to notes (hashes of scripts);
  redemption executes them against a witness stack with block height and the
  transaction sighash in context.

## 3. Cryptographic components

| Role | Prototype implements | Production choice |
|---|---|---|
| Hashes | SHAKE256, domain-separated | same |
| Account signatures | WOTS+ + Merkle tree (XMSS-lite, RFC 8391 family) | SLH-DSA (FIPS 205) or ML-DSA |
| Value commitments | Ajtai: `C = A·r + v·G mod q` (5×16, toy) | module-LWE commitments à la MatRiCT |
| Balance/membership proofs | CDS Σ-OR over "A·x ≡ target" | lattice σ-protocols or STARKs |
| Range proofs | per-bit Σ-OR + sum relation | amortized MatRiCT/Esgin-style |
| Note encryption | toy LWE PKE (65537, 4×12, ±2) | ML-KEM-1024 (FIPS 203) |
| Scripts | stack VM (Bitcoin-like opcodes) | zkVM (STARK-trace verifier) |

### 3.1 Why each family is post-quantum

- **Hash-based signatures** (WOTS+/XMSS/SPHINCS+/SLH-DSA): security reduces to
  hash preimage/collision resistance. Grover gives only a quadratic
  speedup, so SHAKE256 keeps ≥128-bit security against a quantum attacker.
  These are the most conservative PQ signatures — already standardized
  (RFC 8391, FIPS 205) and already running a live chain (QRL).
- **Ajtai/SIS commitments**: binding requires finding a short vector in the
  kernel of a random lattice map — average-case SIS, worst-case lattice
  hardness, quantum-resistant as far as anyone knows. They are *homomorphic*,
  which is what lets the network verify `value_in − values_out − fee ≡ 0`
  without seeing values (Pedersen's trick, on a PQ assumption).
- **LWE encryption**: the KEM is the same hardness family as ML-KEM/Kyber
  (FIPS 203), NIST's standardized post-quantum key exchange.
- **Σ-protocols**: Fiat–Shamir over lattice statements; no pairings, no
  trusted setup (unlike most SNARKs). Hash-based STARKs are the production
  alternative for the zkVM layer.

### 3.2 The shielded spend in one paragraph

A spend transaction publishes: a ring of N note commitments (the real one +
N−1 decoys sampled from the pool), a nullifier, K output commitments with
range proofs, encrypted payloads, and a public fee. The zero-knowledge
OR-proof covers N statements of the form
`C_i − ΣD_out − fee·G = A·x_i` — "some ring member's value, minus the
outputs, minus the fee, opens to zero". Exactly one branch is true; the
Fiat–Shamir transcript reveals nothing about which. Validation gives balance
conservation without any amount, any sender identity, or any recipient.

### 3.3 Range proofs

Each output publishes bit commitments `c_i = A·r_i + b_i·G` for 8 bits, an
OR-proof per bit ("b ∈ {0,1}"), and an opening-to-zero proof of
`Σ2^i c_i − C`. Together: `v ∈ [0, 256)` with no bit revealed. The demo caps
notes at 255 QUA purely to keep witnesses short under toy parameters.

### 3.4 Nullifiers (v0.4: Monero-style key images, provably bound)

Every note carries a public **tag** `T = A·k + w·G` (an SIS commitment to
secret small `(k, w)` derived from the note's nullifier seed — the direct
analogue of Monero's one-time public key). A spend publishes
**`nf = B·k`** (the *key image*, under a second public matrix B) and ONE
combined CDS OR-proof over the stacked matrix `M_comb` proving, for the
SAME ring member: balance, tag opening (`T = A·k + w·G`), and image
(`nf = B·k`).

Consequences:
* **Binding**: the tag pins k by SIS hardness; the proof forces the
  published nf to be `B·k` of the note actually being spent — a forged
  nullifier makes the statement unsatisfiable (tested).
* **Unlinkability**: `T ↔ nf` cannot be matched without k (observers
  would have to solve an SIS/LWE instance; note B ≠ A is essential so
  `T − nf` is not a small multiple of G).
* **Double-spending** replays `nf` — and, unlike v0.3, there is no way to
  dodge the nullifier set by publishing an nf unrelated to the note.
* Production would put the k-derivation hash inside a STARK; SIS-binding
  of the tag is the toy's (sound) substitute.

## 4. Transactions

| | MINT | SPEND | SCRIPT_SPEND |
|---|---|---|---|
| Purpose | transparent → shielded | private payment | redeem a locked note |
| Auth | XMSS signature | **the ZK proof itself** | VM script |
| Amounts | total public, notes hidden | hidden | hidden |
| Anonymity | n/a (by design) | ring of N | single input (script is the point) |
| Proofs | Σ outputs = total; ranges | ring OR-balance; ranges | balance; ranges |

All transactions hash canonically into a sighash over non-witness fields;
every Fiat–Shamir challenge and every XMSS signature binds to it. Tampering
with any public field invalidates every proof (verified in the demo, §6b).

## 5. Privacy analysis — what leaks, honestly

**Hidden**: amounts (commitments + range proofs), sender identity (ring +
proof-of-ownership-as-authorization), recipient identity (window of rotating
LWE addresses; each slot used sparingly), the link input↔output (homomorphic
balance only), the link note↔nullifier.

**Leaked / metadata**: ring size and its composition (which commitments are
plausible decoys — same as Monero); nullifier timing patterns (spent *now*,
anonymity set of "recently-created notes"); fee and output count; mint totals
(the transparent source must be debited publicly); the script *contents* at
redemption time (hash-locked until then); block-level timing correlation
(sender→recipient same-block). Ring members must be script-free — the
prototype's rule that decoys exclude locked notes leaks one bit about note
kinds.

Real anonymizing upgrades (production roadmap): larger rings drawn from the
global pool, decoy sampling that mimics real spend-time distributions (as in
Monero/Cryptonote), Dandelion++ relay, and locktimes on shielded outputs.

**Comparison**:

| Chain | PQ? | Private? | Contracts? |
|---|---|---|---|
| Bitcoin/Ethereum | ✗ | ✗ | ✓ |
| Monero | ✗ (ring sigs on ECC) | amounts & parties | ✗ |
| Zcash | ✗ (Groth16, ECC) | zk notes | ✓ (partially) |
| Zether/Aleph Zero | ✗ | confidential contracts | ✓ |
| QRL | ✓ (XMSS) | ✗ | ✗ |
| **Quanta (this design)** | ✓ by construction | ✓ | predicate ✓ / zkVM roadmap |

## 6. Smart contracts

Today (prototype): predicate scripts on notes — hashlocks, timelocks,
multisig, arithmetic/comparison over SHAKE and the transaction sighash —
all with confidential amounts. This already covers HTLC-style payment
channels and atomic swaps *between shielded pools* (a swap is two
hash-locked notes redeemed on the same preimage).

Production: a zkVM (STARK-proved execution traces — hash-based, hence
post-quantum) over *shielded contract state*: commitments to state,
transitions proven in zero knowledge (Zether/Zexe-style confidential
contracts, but with lattice/hash assumptions). The σ-protocol layer in this
prototype is deliberately shaped so those proofs can replace it piecewise:
every statement is already "I know a short opening of this published target".

## 7. Consensus and networking (sketch, not implemented)

- Any PQ-safe consensus works; nothing in the state machine is
  consensus-specific (single validating node in the prototype).
- Realistic choice: PoS with ML-DSA finalizer signatures, or PoW with
  Equihash/ProgPow-style memory-hard puzzles.
- Networking needs Dandelion++ (relay privacy) and encrypted peer channels
  (ML-KEM handshakes) — both drop-in because the crypto is already PQ.
- Wallet scanning cost scales with `pool_size × window` decryptions; add
  Bloom-filter/ viewing-key delivery in production.

## 8. What the demo shows (`demo.py`)

Genesis → mint 455 QUA confidentially → Alice pays Bob (ring-5, amounts
hidden, no sender identity) → Carol redeems a hash-locked note with a
preimage → Dave's time-locked note rejects early, accepts at height 4 →
2-of-2 multisig confidential note → double-spend rejected, tampered
transaction rejected (proof failure), attempted forgery cannot even
construct a proof → conservation audit passes (Σ private balances =
minted − fees).

## 9. Known limitations — read before drawing conclusions

**This is an educational prototype. Do not put value on it.** Unaudited,
single-node, no consensus, no networking, no side-channel hardening. Item
status as of v0.4 (changed items marked):

1. **Toy lattice dimensions in the default profile** (q=2⁶¹−1, 5×16,
   β=4, γ=136k): chosen so the demo runs in seconds; binding/hiding
   margins are informal, not proven. **A `prod` profile now exists**
   (§9a: 12×32, β=8, γ=8M) with production-grade soundness error —
   dimensions are still demonstration-scale vs NIST level 1/3/5.
2. **Soundness error** — **fixed at the error level**: the `prod`
   profile (challenge space 2047, 6 reps) gives ≈ 2⁻⁶⁶ per proof
   (measured in test_profiles.py); the `demo` profile keeps ≈ 1/50,000
   for speed. **CLOSED as a soundness matter; the proof system itself
   remains toy-sigma, not STARK.**
3. **Nullifier binding — CLOSED** (v0.4): nullifiers are now Monero-style
   key images: every note publishes an SIS tag T = A·k + w·G, the spend
   publishes nf = B·k, and the ONE combined CDS OR-proof over M_comb
   proves balance + tag-opening + image for the *same* ring member.
   A forged nullifier (unrelated to the spent note) is now unsatisfiable —
   the re-spend-with-fake-nf inflation bug is dead and tested
   (test_forged_nullifier_respend_rejected). Residual: production would
   put the k-derivation inside a STARK; SIS binding of the tag is the
   toy's substitute.
4. **Value range is profile-driven** — 8 bits (demo) / **12 bits, 4095**
   (prod, v0.5) — but still far from production 64-bit notes; multi-input
   spends, merge/split trees and fee markets are left out.
5. **KEM — CCA-structure closed (v0.6), parameters still toy**: the KEM is
   now FO-structured (re-encryption check on decapsulation, implicit
   rejection, MAC-tagged payloads) — the transform that turns a malleable
   PKE into a CCA-secure KEM.  No formal proof, and toy dimensions
   (q=65537, 4×12, ±2 errors).  Static window reuse still leaks recipient
   patterns over long horizons.  The long-term-secret space is ±512⁴ ≈
   2⁴⁰; an earlier ±2⁴ = 625-value version actually produced a key
   collision between two unrelated demo wallets (§21.7) before widening.
6. **Signature state — CLOSED where it matters (v0.6)**: the L2 operator
   now signs certificates with SLH-lite (`sphincs.py`), a STATELESS
   SPHINCS+/FIPS-205-family scheme (FORS k=8×16 + one WOTS+ tree of
   2^12 leaves, indices from H(msg)) — a restarted or concurrent
   sequencer cannot double-sign by re-using leaf state, the classic
   operational footgun.  Blob prefixes (\\x01 XMSS / \\x02 SLH-lite) make
   every verification site family-agnostic (dispatcher `verify_sig_blob`).
   Honest residuals: demo leaf space raised to 2^13 (v0.9) → WOTS-key
   birthday collisions need ~2^6.5 ≈ 90 signatures per key (real
   SLH-DSA: hypertree height 60); signature ≈ 6 kB vs XMSS ≈ 1.4 kB (the
   certificate grew 4.8 → 6.4 kB — the statelessness tax, still O(1) per
   window); keygen ≈ 6 s once per key (deterministic, cached per seed).  *Accounts* stay XMSS deliberately: their state
   lives in one wallet process and the ledger enforces leaf freshness —
   statelessness there is a UX choice, not a correctness one.
7. **Constant-time: triaged, hardened where it matters, native core is
   the real fix (v0.8).**  The audit principle: only *secret-dependent*
   timing matters — verification and consensus paths handle public data
   only and need no constant-time guarantee.  Every function is tagged in
   the machine-checked registry `quanta/ct_audit.py`
   (`python -m quanta.ct_audit` prints it); the secret-touching set:

   | site | verdict |
   |---|---|
   | KEM decapsulation (FO re-encryption check) | **real leak — KyberSlash-class; FIXED in the reference (v0.8)**: both keys always computed, `hmac.compare_digest`, branchless `ct_select` mask selection |
   | MAC tag check in `kem.open` | comparison now constant-time; the valid/invalid branch is the output bit itself |
   | prover norm checks on secret witnesses | **branchless accumulation** (`_ct_exceeds`, sign-extended shifts — no short-circuit); rejection retry-count leak is by design (secret-independent when sampling is done right) |
   | `verify_or` early-exit, `vecnorm_inf`, trees, all validation | public data only — harmless, deliberately left alone |
   | bigint arithmetic on secrets (r, k, w, m, s) | **real but unfixable in Python** — native core required |
   | XMSS/SLH signing chain lengths | depend on the public message digest — fine |

   **CI enforcement** (`test_ct.py`, 12 tests): hardened entries that lose
   their mitigation markers fail the build (source check), and the
   hardened set is *branch-leak-free by construction* — executed-line
   traces (`sys.settrace`) are IDENTICAL for honest vs tampered
   decapsulation, and for norm overflow at any position.  Same lines ⇒
   same control flow ⇒ no branch on secret data.  This is the
   deterministic, Python-feasible analog of ctgrind (timing statistics
   are useless under interpreter noise — hence structural, not dudect).

   **The real fix (specified, not built — no Rust toolchain in the
   reference environment)**: move the secret-touching core
   (matrix-vector products over secrets, KEM decapsulation, sampling)
   into a native extension — Rust + PyO3 with the `subtle` crate
   (`ConstantTimeEq`, `conditional_select`) and `zeroize`; use liboqs or
   the pqcrypto crates for ML-KEM/ML-DSA/SLH-DSA rather than hand-rolling
   the standardized parts (this also advances the roadmap's PQ-sig swap);
   pick a word-friendly modulus — ML-DSA's q = 8380417 fits int32/int64
   with Barrett/Montgomery reduction and no data-dependent branches (the
   same switch as the module-lattice item).  Python stays as the
   reference; differential-test native against it on random inputs;
   dudect + ctgrind (secrets marked uninitialized) on the native side.

   **Mitigations meanwhile**: masking (`ct_audit.masked_matvec`
   demonstrates the share-split pattern — linear arithmetic makes it
   cheap); the decapsulation oracle stays LOCAL (wallets scan their own
   outputs; never expose a per-ciphertext network service);
   process isolation for wallets/provers.

   Bottom line, in one sentence: verification handles only public data
   and needs no constant-time guarantee; secret-touching paths use
   `compare_digest` and branchless selection in the reference, and are
   specified to move to a constant-time native core (subtle/liboqs)
   validated by dudect.  Pure Python remains reference-only.
8. **Decoys are gamma-family weighted (v0.5, family swap v0.9)** —
   w(a) = (a+1)^(shape−1)·e^(−a/scale), the parameterized family Monero
   fits to its observed spend-age histogram.  Honest caveat: shape/scale
   are PLAUSIBLE, not fitted — no real chain data exists to fit in a
   demo; production fits the parameters (and samples per-output).

### 9b. What the remaining big items actually require (and why they are
not "just more of the same")

**64-bit note values.**  The obstruction is arithmetic, not ambition: the
per-bit sigma range proof's *sum* witness has norm growing as
β·(2^b−1), and sound rejection sampling needs |e|·|x| < γ < q/2.  With
demo parameters that caps b at ~13 bits even after switching to
multi-limb decomposition (8 limbs of 8 bits: β·(B^k−1)/(B−1) ≈ 2^58.4,
already past the e-slack bound at demo ETA).  Real 64-bit confidential
values need *amortized/inner-product* range proofs (Bulletproofs-style
logarithmic relations over lattice commitments — MatRiCT/Esgin et al.),
a different proof shape than this codebase's per-bit sigma structure —
or a larger modulus q (which cascades into every parameter).  Documented
with numbers rather than hand-waved.

**NIST-scale lattice dimensions.**  The profile table (§9a) is the hook —
dimensions, β, γ, ETA, REPS, and now RANGE_BITS are profile-driven, and
`test_profiles.py` proves the whole protocol runs unchanged under the
`prod` profile.  But the demo/prod dimensions (5×16 / 12×32 over q=2^61)
are demonstration-scale: real ML-DSA/ML-KEM class security uses *module*
lattices (polynomial rings, NTT-friendly arithmetic, q≈2^32) — swapping
those in is new algebra in `lattice.py` (ring operations replacing these
integer matrices), not a table edit.  The honest statement: the
architecture is parameter-agnostic; the arithmetic layer is demo-grade.

**zk / optimistic operator modes.**  The certificate interface
(core + one signature + three roots) is deliberately frozen so these drop
in without settlement changes; what they need is external-grade tooling
(a STARK prover over the window trace, or a fraud-proof wiring exercise
for optimistic mode) — §18.2/§18.3.

### 9a. Parameter profiles (v0.5)

| | demo (default) | prod (`QUANTA_PROFILE=prod`) |
|---|---|---|
| challenge space | 15 | 2047 |
| repetitions | 4 | 6 |
| soundness error / proof | ≈ 2⁻¹⁴·⁵ | **≈ 2⁻⁶⁶** |
| dimensions (KDIM×D, β, γ) | 5×16, 4, 136k | 12×32, 8, 300M |
| note value range | 8 bits (255) | **12 bits (4095)** |
| payload value bytes | 1 | 2 |
| spend cost (pure Python) | ~40 ms | ~70 ms |

The `prod` profile runs the *identical* protocol end-to-end (mint → ring
spend → forged-nullifier rejection — test_profiles.py), which is the point:
the design is parameter-driven; swapping to module lattices of real NIST
levels touches only `lattice.py`'s profile table.

## 10. Production roadmap (order matters)

*Superseded by the updated roadmap in §22, which reflects the aggregation
tier's actual state.*

## 11. Prior art

- **Zether** (Bünz, Agrawal, Boneh, Fisch, 2019) — confidential smart
  contracts on Ethereum: the homomorphic-balance proof pattern this
  prototype adapts to lattices.
- **MatRiCT** (Esgin, Steinfeld, Liu, Liu, 2019) — post-quantum
  confidential transactions: the reference for production range proofs.
- **Zcash** (2016–) — note/nullifier/commitment-pool architecture (pre-PQ).
- **Monero / CryptoNote** (2014) — ring signatures, nullifiers, decoy
  sampling lessons.
- **QRL** (2018–) — live XMSS chain proving hash-based signatures work.
- **FIPS 203/204/205** (2024) — ML-KEM, ML-DSA, SLH-DSA standards.
- **RFC 8391** — XMSS; **SPHINCS+** (Bernstein et al.) — stateless
  hash-based signatures.
- **STARKs** (Ben-Sasson et al., 2018) — hash-based, transparent zk proofs.
- **Picnic** (Chase et al.) — symmetric-crypto signatures; same "MPC in
  the head" spirit that a production zkVM would use.

## 12. Running the prototype

```
python3 -m unittest -v test_quanta       # base protocol: 37 tests
python3 -m unittest -v test_aggregation  # aggregation tier: 24 tests
python3 -m unittest -v test_profiles      # prod-parameter profile: 2 tests
python3 -m unittest -v test_testnet      # devnet-0 multi-node testnet: 11 tests
python3 -m unittest -v test_ct           # constant-time guard: 12 tests
python3 -m unittest -v test_da           # v0.9: DA/dandelion/blake3/caps: 17 tests
python3 -m unittest -v test_audit        # audit-readiness guard: 20 tests
python3 demo.py                          # base economy walkthrough (~2 s)
python3 demo2.py                         # two-tier amortization demo (~50 s)
python3 demo3.py                         # devnet-0 testnet run (~30 s)
QUANTA_PROFILE=prod python3 -c "..."     # run anything at prod parameters
```

Transcripts: `demo_output.txt`, `demo2_output.txt`. Modules: `quanta/hashing.py`
(SHAKE + canonical encoding), `quanta/wots.py` + `merkle.py` + `sig.py`
(XMSS-lite), `quanta/lattice.py` (commitments, Σ-OR, range proofs, batch
verification, profiles, the B matrix and combined statement matrices),
`quanta/kem.py` (toy LWE), `quanta/notes.py` (note model + nullifier
secrets/tags/images), `quanta/vm.py` (script VM), `quanta/tx.py`
(transaction structures + combined statement builders),
`quanta/chain.py` (ledger/validation), `quanta/wallet.py`,
`quanta/notetree.py` (incremental commitment tree),
`quanta/aggregator.py` (the aggregation tier), `quanta/settlement.py`
(O(1) verifier + exit hatch), `quanta/nulltree.py`
(nullifier SMT: membership + non-membership proofs), and
`quanta/sphincs.py` (SLH-lite stateless signatures for the operator),
`quanta/net.py` + `quanta/testnet.py` (devnet-0: simulated P2P fabric
with Dandelion++ stem/fluff, multi-node testnet, faucet, snapshot/restore,
static explorer), `quanta/erasure.py` (Reed–Solomon DA shares over
GF(2^61−1)), and `quanta/ct_audit.py` (side-channel triage registry +
masking demo, machine-checked by `test_ct.py`).

---

# Part II — The aggregation tier: O(1) settlement for a PQ-private chain

## 13. The problem: verification is the wall, not proving

Post-quantum proofs and signatures are heavy (§ Part I table): an ML-DSA
signature is ~3.3 kB and ~0.2–0.5 ms to verify; a lattice range proof is
kilobytes per note; a STARK certificate is 40–200 kB. A private chain
forces a proof onto *every* private state transition. At 1,000 private
transactions per block, naive L1 validation of just the signatures is
3.3 MB and ~0.5 s — before a single range proof is checked. Block time and
gas limits collapse. The aggregation tier moves that Θ(N) work off the
settlement layer's critical path:

```
users ──submit (instant, queued)──► AGGREGATION TIER
                                    │ Phase A: verify every sigma proof of the
                                    │   window in ONE batched linear equation
                                    │ Phase B: state checks + apply + notify
                                    │ certificate: roots ∥ tx-root ∥ accounting,
                                    │   signed once with the operator's XMSS key
                                    ▼
                       SETTLEMENT (L1): finalize(cert) = O(1)
                                    one XMSS verify + two root comparisons,
                                    independent of window size
                                    anchors the L2 note-tree root
                                    hosts the EXIT HATCH
```

The work is not eliminated — physics forbids that. It is **done once, off
every full node's critical path, and parallelizable** (per-tx verification
is embarrassingly parallel across lanes; the batch fold itself splits
hierarchically). What every full node must *synchronously verify* drops
from Θ(N·proof) to one signature plus two roots.

## 14. The certificate and what L1 verifies

```
core = [CERT, window_idx, prev_cert_hash,
        state_before = (pool_root, null_root),
        state_after  = (pool_root, null_root),
        txroot, n_tx, deposits, mint_total, fee_total]
sig  = operator XMSS signature over SHAKE(core)
```

`finalize(cert)` on a settlement node checks: window index chains; previous
certificate hash chains; `state_before` equals the currently anchored roots
(rejects stale/forked certificates); the operator's one hash-based
signature; treasury covers declared deposits. Then it anchors
`state_after` and credits the fee vault. That is the entire per-window cost
— measured at **0.4–0.5 ms** in the prototype (dominated by the XMSS
verify) for windows of 5, 25, and 100 transactions alike.

## 15. Batch verification: one linear equation per window

Every sigma statement of every transaction in a window has the same linear
shape `A·z ≡ t + e·C (mod q)`. The aggregator folds them all with
Fiat–Shamir-derived random coefficients α:

```
A·(Σ αⱼ zⱼ) ≡ Σ αⱼ (tⱼ + eⱼ Cⱼ)   (mod q)
```

One matrix–vector product replaces thousands; per-instance checks that
must stay individual (norm bounds, challenge consistency) remain individual
and cheap. Soundness: any false equation survives the fold with
probability ≤ #bad/q (Schwartz–Zippel over the α from the transcript
hash).

**Measured, honestly**: ~1.3× in the pure-Python prototype — because
Python-level overhead (hashing transcripts, encoding nested lists)
dominates over the arithmetic, so removing 90% of the multiplications
barely moves wall-clock. In a native implementation (C/Rust, AVX) the
per-equation matrix-vector product is precisely what dominates, and the
fold's arithmetic advantage (~8× fewer multiplications per equation)
translates accordingly. The architectural win is unaffected either way —
see §17 for the number that matters.

## 16. Data availability accounting

The certificate is the only thing every node must *verify*, but not the
only thing the system must *store*: proofs, encrypted payloads and
commitments are still required for trustless exits and recipient
scanning. Per 100-transaction window, measured: certificate 4,827 B (O(1))
vs full transaction data 2,088,900 B (~20.9 kB/tx). Production splits
these: the certificate goes on the settlement layer; the tx data goes to
a blob/DA market (EIP-4844-style) that the aggregation tier must publish
within the fraud window, with erasure-coding assurances.

## 17. Measured results (demo2.py, single core, pure Python)

| Window N | naive-L1 verify | batched verify | L1 finalize | amortization |
|---:|---:|---:|---:|---:|
| 5 tx | 20 ms | 7.5 ms | 0.4 ms | **50×** |
| 25 tx | 108 ms | 42.8 ms | 0.4 ms | **252×** |
| 100 tx | 417 ms | 155.7 ms | 0.5 ms | **879×** |

Read the right-hand column as: *the total verification work every full node
does per window, divided by what it actually does after finalization.* The
naive column grows linearly (it is Θ(N·proof), single-threaded here — in a
real L1 every validator pays it); the finalize column is constant — one
XMSS signature and two root comparisons regardless of N. Note these are
toy-parameter proofs; production proofs are 10–100× heavier, so the
*ratios* grow correspondingly in the aggregation tier's favor.

## 18. Trust modes: the same certificate, three accountability models

1. **Trusted operator (implemented)** — the prototype's mode. One
   operator key signs certificates; users rely on the exit hatch
   (§19) against misbehavior. This is exactly how today's validiums and
   optimistic-rollup training wheels run.
2. **Optimistic (fraud window)** — certificates are asserted, and a
   challenge window lets anyone submit a fraud proof re-executing one
   contested transaction on L1 at full per-tx price. The certificate
   interface is unchanged; only *who* is accountable changes. The VM and
   all validation logic already exist in the prototype (chain.py) — this
   mode is a wiring exercise.
3. **zk (recursive STARK)** — the production endpoint. The operator (or
   a decentralized prover network) proves in zero knowledge that it
   executed the window correctly — every signature verified, every
   balance conserved, every nullifier fresh — and L1 verifies one STARK.
   Hash-based STARKs are post-quantum (no pairings). Literature numbers for
   context: STARK verification runs in a few ms with 40–200 kB proofs —
   exactly the scale of the certificate it would replace; recursion
   (STARK-over-STARK) composes windows into hours-long chains at O(1)
   L1 cost. The prototype deliberately keeps the certificate interface —
   core + one signature — so this upgrade swaps *what proves the work*
   without touching the settlement rules.

## 19. The exit hatch — non-cooperative, with a public audit log

Exits are two-phase and enforced by state rules, not operator goodwill:

1. **Intent.** A user files an exit intent on L1: a membership witness for
   the note's commitment against the *anchored* pool root, plus a range
   proof, plus the note's nullifier. L1 verifies both immediately; the
   intent sits in a public pending list.
2. **Challenge period (one window).** Anyone who knows the note was already
   spent on L2 can challenge the intent; a successful challenge voids it.
   In the prototype the *operator* detects conflicts (their nullifier set
   is where the conflict is visible) and L1 voids the intent — the demo
   shows a spend-then-exit fraud being caught this way. Trustless
   challenges by *anyone* need nullifier-tree membership proofs — roadmap
   item #1.
3. **Fold.** At the next finalize, L1 itself folds each surviving
   intent's nullifier into the anchored null-root and admits the note to
   the refuge pool. This is an L1 state transition the operator cannot
   forge, skip, or fake.
4. **Forced absorption.** The next certificate's `state_before` must equal
   the amended anchored root — so the operator MUST fold the same exit
   nullifiers into its own null-root before sealing the next window, or
   the certificate is rejected as stale/forked. Cooperation is replaced
   by a validity rule: the operator's "mirror" is now reading public data
   and folding the same set, mechanically. The demo proves the enforcement
   both ways: an un-absorbing operator's certificate is *rejected*, and
   after resync + absorption the chain continues.

The **audit log** is the paper trail: every intent, challenge, and fold is
public on L1, and the whole chain — certificates × folds — recomputes
from the logs alone (`settlement.audit()` in the prototype; any watcher in
production). Absorption compliance is not a promise; it is checkable. The
test suite tampers with the log and the recompute fails.

Honest remaining gap (v0.5): challenges are now **trustless** — any party
holding L2 data challenges with an SMT membership proof against the
anchored nullifier-set root, and users verify freshness ("not yet spent on
L2") with non-membership proofs (§21.2).  What still rests on the
operator: the SMT root itself is operator-attested (L1 cannot recompute
it from logs alone — it summarizes L2's spent set; the audit checks its
shape, not its value), so a *complicit* operator could publish a wrong
root and thereby break challenge evidence — bounded by the window,
logged, and eliminated by zk mode, which proves the root along with the
window.  (The exit intent itself is cryptographically bound since v0.4:
the intent carries a range proof AND a nullifier-binding proof — nf = B·k
with (k, w) opening the note's tag — so an exitant cannot file a fake
nullifier to dodge the L2 double-spend set.)

## 20. Privacy interaction: aggregation widens anonymity sets

On L1, a private spend's anonymity set was its ring; on L2, the spend is
inside a batch whose commitments all land in one window — timing and
correlation must now reason about the whole window, not one transaction.
Ring decoy sampling still leaks note-age distributions (§5); the window
structure does not fix that, but it does bundle the *observable* (which
notes were created when) across many users' outputs. Dandelion++ relay
between wallets and the aggregator remains the necessary complement.

## 21. Part II limitations — read before drawing conclusions

Everything in §9 applies to the base protocol; these are the
aggregation-tier's own honest gaps:

1. **Single trusted operator** (mode 1 above). No fraud proofs, no
   recursive proofs yet — those are wiring (§18.2) and external-tooling
   (§18.3) paths on a *fixed* interface, not new architecture. Exit
   absorption, however, is NO LONGER cooperative: L1 folds exit
   nullifiers into the anchored root itself and the chaining rule forces
   the operator to absorb (§19) — the operator's remaining trust surface
   is the window *content*, not the exits.
2. **Nullifier proofs — CLOSED (v0.5)** for challenges and freshness: the
   certificate now carries a third root — a sparse Merkle tree over the
   nullifier set — giving membership proofs (any party challenges a
   fraudulent exit trustlessly against the anchored root) and
   non-membership proofs (users verify "this note is still unspent on
   L2").  The hash-chain root is retained because it is the one L1 can
   FOLD exit nullifiers into (absorption enforcement).  Residuals: the
   SMT root is operator-attested rather than L1-recomputable (zk mode
   proves it — see §19); depth raised to 32 (v0.9) so index collisions
   need ~2^16 distinct nullifiers (beyond demo scale); and
   non-membership proofs certify only "unspent as of the last anchor."
3. **Data availability — simulated (v0.9), not real**: the sequencer can
   now publish window data as Reed–Solomon erasure shares (GF(2^61−1),
   any k of n reconstruct, tamper detected via the data root —
   `erasure.py`), and devnet nodes reconstruct from shares.  Still
   in-memory and single-source: a real DA market (blob fees, erasure-
   coded with sampling, multi-blobber) remains a mainnet gate.
4. **No L2 consensus** — one aggregator serializes the window. Real
   deployments need sequencer rotation, forced-inclusion queues, and
   multi-prover races; all orthogonal to the certificate format.
5. **Batch soundness is per-window-error bounded** (≤ #bad/q); with toy
   q ≈ 2⁶¹ this is negligible, but the α-derivation, batching of range
   proofs, and malformed-proof handling are unaudited demo code.
6. **The 879× amortization is a *ratio between the same work paid in
   different places*, not free verification** — the aggregator (and in mode
   3, the prover network) pays the Θ(N) cost once; full nodes pay O(1).
   That is the entire promise of the tier, stated precisely.
7. **A real lesson, fixed during development**: the toy KEM originally
   drew its long-term secret from a 5⁴ = 625-value space, and two
   *unrelated demo wallets collided on one key — one could decrypt the
   other's notes.* The secret space is now ±512⁴ ≈ 2⁴⁰ (still toy;
   production ML-KEM has ≥ 2²³²). Toy parameters don't just weaken
   security margins — they break *correctness of ownership*.

## 22. Updated roadmap

Done in this prototype (Part I + Part II): PQ signature layer, private
notes with ring spends (age-weighted decoys, v0.5), script contracts,
two-tier aggregation with O(1) settlement, batch verification, incremental
commitment tree, a **non-cooperative exit hatch** (two-phase intents,
**trustless SMT-membership challenges** and **user freshness proofs**
(v0.5) on top of L1-enforced absorption and a public audit log — §19),
**provably-bound nullifiers** (v0.4, §3.4), a **`prod` parameter
profile** with 2⁻⁶⁶ soundness error and 12-bit notes (§9a), a
**stateless SLH-lite operator key** (v0.6 — restart/concurrency-safe
certificate signing, §9.6), an **FO-structured CCA KEM** for note
payloads (v0.6, §9.5), CT triage with branchless hardening + CI guard
(v0.8, §9.7), and the v0.9 engineering fixes: **raised demo caps**
(SMT depth 32, SLH leaf space 2^13), **gamma-family decoys**,
**Dandelion++ relay** (sim), **RS-erasure DA mode** (sim), and a
**BLAKE3 hash backend** (`QUANTA_HASH=blake3`) proving hash agility.

1. Optimistic mode: fraud proofs over the same certificate (wiring).
2. zk mode: STARK prover over the window execution — proves the window
   AND the nullifier SMT root, closing §19's last operator-attested piece.
3. Native constant-time core + module-lattice parameters — ONE rewrite of
   the secret-touching arithmetic (matvec over secrets, KEM decaps,
   sampling): Rust/PyO3 + `subtle` + liboqs/pqcrypto (constant-time
   ML-*), word-friendly modulus (q = 8380417-class), differential-tested
   against this Python reference, dudect/ctgrind-validated (§9.7);
   ML-KEM-1024 for payloads.
4. Sequencer rotation + real transports.  Dandelion++ relay (stem/fluff,
   v0.9 sim) and DA erasure coding (v0.9 sim) exist; production needs them
   over real networks.
5. zkVM for stateful shielded contracts (Zether-style on lattices).
6. External audits before any mainnet.

## 23. Prior art for Part II

- **Validity rollups / validiums** (StarkWare, zkSync, Arbitrum) — the
  certificate/amortization pattern, pre-quantum.
- **Zcash note-commitment trees** — the incremental fixed-depth tree and
  nullifier design this tier borrows.
- **StarkEx / Cairo / Circle STARKs** — production STARK verification
  times and proof sizes backing §18.3's estimates.
- **Esgin et al. (MatRiCT)** — batch-friendly lattice confidential
  transactions; the fold in §15 is the toy analogue of their amortization.
- **Alpen Labs** — STARK-verified layers anchored to Bitcoin; the same
  "PQ proofs must fit the host chain's budget" argument that motivates
  this tier.

## 24. devnet-0: the testnet stage (v0.7, extended v0.9)

**What it is** (`quanta/net.py`, `quanta/testnet.py`, `demo3.py`,
`test_testnet.py`, `test_da.py`): a multi-node testnet on an
event-driven *simulated* P2P fabric — nodes with inboxes, per-message
latency, optional drops, partitions, gossip, **Dandelion++ stem/fluff**
(v0.9: the origin is excluded from the stem, so observers always
attribute the fluff — mechanism only, no adversary modeling), and
**DA-market mode** (v0.9: the sequencer publishes window data as
Reed–Solomon shares instead of direct WINDOW_DATA; nodes reconstruct
from any k of n and verify against the data root).  No real sockets;
deterministic; the message schema (CERT, WINDOW_DATA, DA_SHARE,
EXIT_INTENT, CHALLENGE, TX, DEPOSIT, FAUCET_REQ) is the stable interface
a real transport (libp2p/QUIC + ML-KEM handshakes) would replace.  The
hash backend is switchable (`QUANTA_HASH=blake3`) — a consensus-critical
loud-fail switch, not a silent fallback.

**Topology**: 3 full L1 verifiers (one additionally syncs L2 nullifiers
from broadcast tx data — the trustless challenger role), a sequencer
(SLH-lite stateless key; tracks public exit intents and absorbs what L1
folds — the §19 rule exercised over the network), a capped faucet, and
wallets that rebuild their note pool + commitment tree purely from
broadcast data (the DA blob) — exit witnesses need nothing but broadcast
history.

**What devnet-0 validates (all tested + demonstrated)**:
- every node independently finalizes certificates and converges to the
  same three anchored roots (consistency check; a fork would show as
  divergence + alerts, not resolution);
- fraudulent exits challenged by an *independent* sync node with its own
  SMT rebuilt from broadcast data — and the challenge itself is a
  gossiped message each node verifies before voiding (a protocol fix this
  stage surfaced: challenges must reach all L1 nodes, not just one);
- rogue (forged) certificates rejected by every node with state unchanged;
- partitions: a node lags, heals, catches up by gossip re-announce;
- double-spends submitted over the wire rejected at the window;
- snapshot / restore / continue — ops rehearsal for restarts (stateless
  operator signatures make restarts non-catastrophic);
- a static self-contained explorer artifact (`explorer.html`).

**Honest scope**: trusted-operator mode with monitoring — there is NO
BFT consensus; the testnet *detects* divergence, it does not resolve it.
Snapshot files are devnet artifacts (trusted data).

**Mainnet gate checklist** (what stands between devnet-0 and a mainnet
candidate, in dependency order):
1. BFT consensus on certificates (e.g. HotStuff-class with ML-DSA votes)
   + sequencer rotation and forced-inclusion queues.
2. Real transports (libp2p/QUIC, ML-KEM handshakes) + Dandelion++ relay
   privacy + a DA market (4844-style blobs) with erasure coding.
3. zk or optimistic operator mode (§18.2/§18.3) — the certificate
   interface is frozen for exactly this.
4. NIST-scale module-lattice parameters + amortized 64-bit range proofs
   (§9b) + ML-KEM-1024.
5. Constant-time native implementations (§9.7) + external audits.

## 25. External-audit readiness (v0.9.1)

The repo now carries the artifacts an external auditor needs (see
AUDIT.md — the auditor's entry point):

* **AUDIT.md** — scope/threat model, security-critical paths ranked by
  attack surface with their guard tests, the claim inventory, the
  limitation triage, and five self-identified hard questions (CDS
  transcript statistics at demo ETA, batch-fold grouping, exit-game
  races, FO distinguishers, SLH-lite digest reuse).
* **SECURITY.md** — reporting policy + threat-model edges; explicitly
  "no audit, no value" with the fix-with-regression-test standard.
* **`scripts/audit.sh`** — one-command reproduction of everything
  (suites, demos, transcript attack-marker checks).
* **`test_audit.py`** — machine-checked audit readiness, mirroring
  reference PQ libraries (go-clatter): pinned KAT vectors (a diff in
  them is a finding, since hash-affecting changes are
  consensus-critical); a claims↔tests matrix; doc-drift guards
  (version, suite counts, module map — these caught live drift on their
  first run); per-module test coverage; fail-loud config guards
  (invalid QUANTA_PROFILE/QUANTA_HASH abort — the silent-fallback class
  was found and fixed *by this audit pass itself*).
* **go-clatter as the external-validation reference:** its
  byte-for-byte interop + 1260 ACVP-vector methodology is the named
  template for the native-core differential harness (§9.7/§9b).
  Honest status: no Go/Rust toolchain in this environment; the contract
  is specified (AUDIT.md §8) so the harness is reviewable before it
  exists.

## 26. The confidential DEX leg (v0.10)

This section is what v0.10 actually shipped, and what it did not.

### 26.1 What shipped

**Two-asset notes.** A note now can carry two values in one commitment:

    C = A·r + v1·G + v2·G2                     (commit2, lattice.py)

with `G2` a second independent public generator (seeded, and the tests
sanity-check that G2 is not a small multiple of G — binding needs two
independent directions).  Homomorphism holds in *both* value slots, so
conservation equations can be stated per asset.

**Two-asset range proofs.** `prove_range2(v1, v2, r, aux)` decomposes
both values bit-wise and proves each bit with a CDS OR-proof in its own
value slot — bit i of v1 against the G direction, bit i of v2 against
the G2 direction — plus two sum proofs that the committed bits add up
to the committed values *in the presence of each other* (the sum
statements are deliberately cross-coupled: the v1 sum is proven over
M_val2, the v2 sum over M_val1 — this is what makes substituting a
fake (v1', v2') pair with the same C unsatisfiable).  Demo profile
bounds both values to the 8-bit range.

**MINT2.** An account-signed two-asset mint: asset-1 total is debited
from the signer's transparent balance; asset-2 is *faucet semantics*
(devnet-0's second asset is minted freely — a real two-asset chain
would custody or bridge the second asset's supply; this is documented,
not papered over).  A single OR-proof commits Σoutputs to
(total1·G + total2·G2), per-output `range2` proofs bound both amounts.

**The swap pool.** One `SwapPool` (dex.py) holds its *entire* reserves
in ONE rolling two-asset note, created on-chain by a MINT2 (a note that
was never minted cannot be spent — the ledger's note-pool check makes
off-chain bookkeeping unspendable).  A swap is single-user AMM style:

  * inputs (named, no ring): the user's single-asset note + the pool's
    rolling note,
  * outputs: the user's fill note, the user's change note, and the
    pool's updated note — the pool output secret *is* the rolling
    note, so swap N+1 spends exactly what swap N created,
  * quote: constant-product with a 0.3% fee, computed by the operator
    on the *private* reserves (wallet-side arithmetic; the chain never
    sees it),
  * proofs: ONE conservation OR-proof on
    `in1 + pool_in − Σoutputs − fee·G` — which opens to zero iff BOTH
    asset flows conserve — plus per-input nullifier-binding proofs
    (the v0.4 M_bind statement, sound as separate statements here
    because SWAP inputs are NAMED — there is no ring to mix), plus
    per-output two-asset range proofs.

The chain verifies conservation, binding, ranges, nullifier freshness,
and note-pool membership — and sees no amount, no reserves, no price.
The same swap works in both directions (asset-2 → asset-1) through the
same rolling note.

### 26.2 What deliberately did NOT ship (the honest list)

1. **No on-chain price check.** The pool's constant-product quote is
   operator-side arithmetic on private reserves; the chain verifies
   *conservation*, not the price.  A malicious operator quoting badly
   steals *fairness*, not *solvency* — reserves always balance — but
   that is still a real gap: an on-chain-enforced confidential
   constant-function invariant (`C ≤ product bound` as a committed
   relation) is the natural next statement and is NOT built.  (This is
   the item dex.py's docstring points at.)
2. **Single swapper per tx.** The construction proves conservation for
   exactly two inputs (user note + pool note).  Concurrency — two
   swappers racing for the same rolling pool note — is a mempool/
   sequencing problem the devnet does not model.
3. **No LP shares, no fees-to-LPs accounting, no multi-hop routing.**
   The 0.3% fee leaves with the pool note; nobody's liquidity position
   is tokenized.
4. **Demo-range reserves.** Two-asset values are 8-bit in the demo
   profile (the same 12-bit prod profile extends both slots).
5. **Second-asset supply is faucet semantics** (26.1, MINT2).

### 26.3 Evidence

`test_dex.py` (15 tests): commit2 homomorphism/generator independence/
range2 honest-vs-forged; two-asset payload roundtrip + wrong-key
rejection; funded balances; the full swap lifecycle with conservation
assertions on private books; reverse-direction swaps; the rolling-note
property across consecutive swaps; non-conserving swaps rejected
(tampered output commitment, pinned to the conservation failure — built
FRESH so the rejection is the proof, not freshness); double-spend
rejected; forged-nullifier re-spend rejected (both nullifiers faked on a
fresh tx); corrupted per-input binding proof rejected (binding check
specifically); constant-product quote math with price-impact ordering;
and a SWAP/MINT2 wire-codec roundtrip (the DEX is devnet-transportable).

The tamper tests deliberately build FRESH transactions (`submit=False`):
replaying an already-accepted tx would be rejected by nullifier
freshness before the proof under test ever ran — a rejection for the
wrong reason is a false pass.

## 27. Proof-of-work (v0.11)

### 27.1 Design

Every block header commits, under the **active hash backend** (SHAKE256
default; `QUANTA_HASH=blake3` switches the PoW family — Alephium's), to:

    H(b"POW", prev, height, timestamp, miner, txids, nonce)

and must have ≥ `difficulty` leading zero bits.  Difficulty starts at
1 (configurable per chain), retargets every 16 blocks toward a target
block time (default 2s) by the log2 of the speed error, clamped to
±2 bits per window and [1, 20] overall — a simplified Bitcoin EMA
stand-in, documented as such.  Work is exponential in bits, so the
correction is in bits, not factors.

**Coinbase.**  The block's miner (transparent XMSS account named in
the header) receives subsidy(height) + every fee swept since the last
block.  Subsidy: 50 QUA halving every 100 blocks, floored — the whole
series sums to **exactly 9,700 QUA** (the ideal geometric series says
10,000; integer flooring eats the last 300; the test pins the real
number).  The 21M genesis is a **documented pre-mine**.  Fees are
value-consistent: spends prove `input − outputs − fee ≡ 0`, so the fee
value is destroyed on the private side and re-issued to the miner on
the transparent side.

**Receiving blocks.**  `Ledger.receive_block` validates header-first:
exact height and prev-hash linkage, declared difficulty must equal the
chain's expected retarget, ONE hash recomputation proves the work,
txids must recommit to the block's transactions, no duplicates, every
tx must be one this node already holds pending (txid content-matched —
the demo has no transaction relay), timestamps sane (≥ last block − 2s,
≤ now + 1h), miner a well-formed account.  Only then does coinbase
pay **the block's** miner.

**The pipeline.**  `python3 -m quanta.miner` mines a fresh chain,
shows live stats, retargeting, and the PoW→privacy flow (coinbase
→ confidential notes).  Only public data is hashed — no
secret-dependent timing anywhere in the PoW path (§9.7 triage: N/A).

### 27.2 What it is NOT (the honest list)

1. **Not a consensus protocol.**  Single linear chain, no fork choice,
   no reorgs, no block relay between nodes, no timestamping authority.
   A real deployment is the mainnet-gate item (§24) — PoW vs BFT is
   a decision we deliberately do not smuggle in through a demo.
2. **Miner-controlled timestamps.**  The retargeter reads miner-set
   timestamps; a patient miner can lie to steer difficulty (classic
   difficulty-manipulation games).  Demo-scale, documented, unmitigated.
3. **Single-miner economics.**  The demo chain's coinbase accrues to
   whoever runs the miner; there is no difficulty market, no mining
   pools, no energy reality — the environmental cost of real PoW is a
   design-level tradeoff we flag rather than hide.
4. **Hashrate ceiling.**  MAX_DIFFICULTY 20 (~1M hashes/block in pure
   Python) bounds the demo; the cap is a performance rail, not a
   security parameter.

### 27.3 Evidence

`test_pow.py` (28 tests): leading-zero-bits and meets; deterministic
mining (KAT-pinned) and header-field commitment; subsidy halvings and
the exact 9,700 cap; chain work; retarget up/down/clamps/short-history;
mining integration (linkage, flat difficulty below the window, txid
commitment, fees-to-miner); and the receive-block attack surface
(tampered nonce → no-work, wrong difficulty, bad prev, stale height,
txid tamper, unknown tx, future timestamp, bad miner, replay, and the
BLAKE3 backend).  `demo5.py` runs the full story with five rejected
header attacks; the transcripts are checked by `scripts/audit.sh`.

— End of design document.
