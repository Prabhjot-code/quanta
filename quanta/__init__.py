"""Quanta — a post-quantum private smart-contract cash prototype.

Pure-Python, stdlib-only demonstration chain with:
  * hash-based (WOTS+/Merkle, SPHINCS-family) account signatures,
  * lattice-style (SIS/Ajtai) homomorphic commitments with zero-knowledge
    sigma proofs (ring-OR membership + balance conservation, range proofs),
  * Monero-style BOUND nullifiers: per-note SIS tags + key images proved
    in the same OR-proof as balance (closes the forged-nullifier
    re-spend hole),
  * toy-LWE key encapsulation for encrypted note payloads,
  * a stack-based smart-contract VM over script-locked confidential notes,
  * a two-tier aggregation architecture: batched verification per window,
    ONE certificate per window, O(1) settlement finalization, and a
    non-cooperative two-phase exit hatch with L1-enforced absorption,
    TRUSTLESS challenges (nullifier SMT membership proofs) and user
    freshness proofs (non-membership), plus a public, recomputable exit
    audit log,
  * age-weighted ring decoys (Monero's spend-distribution lesson),
  * STATELESS operator signatures (SLH-lite, SPHINCS+/FIPS-205 family):
    restart- and concurrency-safe certificate signing; self-describing
    signature blobs (\\x01 XMSS / \\x02 SLH-lite) with a common verifier,
  * an FO-structured (CCA-shaped) toy-LWE KEM for note payloads:
    re-encryption decapsulation check, implicit rejection, MAC tag,
  * parameter profiles: "demo" (default, fast, 8-bit notes) and "prod"
    (QUANTA_PROFILE=prod — 2^-66 soundness error, 12-bit notes),
  * v0.9 engineering fixes: raised demo caps (SMT depth 32, SLH leaf
    space 2^13), gamma-family decoys, Dandelion++ relay on the sim
    fabric, Reed-Solomon erasure-coded DA shares (any k of n
    reconstruct), and a switchable hash backend (QUANTA_HASH=blake3 —
    consensus-critical, loud-fail, never a silent fallback),
  * devnet-0: a multi-node testnet on a simulated P2P fabric (net.py +
    testnet.py) — independent L1 verifiers with consistency checks,
    trustless fraud challenges by an independent sync node, partitions
    and gossip catch-up, a faucet, snapshot/restore, and a static
    explorer page,
  * constant-time TRIAGE (§9.7): only secret-dependent timing matters —
    the KEM's FO re-encryption check and the prover's secret norm checks
    are hardened branchless (compare_digest + mask selection), with a
    machine-checked audit registry (ct_audit.py) and CI trace-equality
    tests (test_ct.py) proving identical control flow for honest vs
    tampered inputs.  Secret bigint arithmetic remains Python-timing;
    the native core (Rust/PyO3 + subtle + liboqs) is the specified fix,
  * v0.10 DEX leg (§26): two-asset notes commit2(v1,v2,r) with a second
    generator G2, per-bit two-asset range proofs (prove_range2), a
    MINT2 faucet-minted second asset, and a confidential constant-product
    swap pool whose single rolling note carries both reserves — swaps
    prove one two-asset conservation equation + per-input nullifier
    binding + two-asset ranges, and the chain never sees an amount,
  * v0.11 proof-of-work (§27): mined block headers (difficulty =
    leading zero bits under the active hash backend), retargeting
    toward a target block time, coinbase subsidy (halving schedule,
    capped 9,700) plus swept fees to the miner, header-first
    validation of received blocks (no-work / wrong-parent / txid-
    tampered / replayed / difficulty-lying blocks rejected), and a
    one-command demo miner (python3 -m quanta.miner).  Single-chain
    demo — no fork choice or reorg, by design.

TOY DIMENSIONS — see DESIGN.md §9 before drawing any conclusion from
this code.
"""

__version__ = "0.11.0"
