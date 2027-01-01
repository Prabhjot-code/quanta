"""Transaction structures and shared statement builders.

Three transaction types, all fully validated by the Ledger (chain.py) and
the AggregationLayer (aggregator.py):

  MINT         transparent account (XMSS) → confidential note(s).
               Proves Σ outputs commit to the public `total`.

  SPEND        shielded payment: a ring of N notes (each member a
               (commitment, nullifier-tag) pair; 1 real + N−1 decoys), a
               nullifier, confidential outputs.  ONE combined CDS OR-proof
               over the stacked matrix M_comb proves, for *some* ring
               member, ALL of:
                   balance:  C_i − ΣD − fee·G = A·x
                   tag:      T_i = A·k + w·G        (opens the tag)
                   image:    nf  = B·k               (published nullifier)
               — the nullifier is cryptographically bound to the same ring
               member that satisfies balance, so a forged nullifier (one
               unrelated to the spent note) cannot be used to dodge the
               double-spend set.  Authorization IS the proof — no account
               signature, so nothing links the spender to an identity.

  SCRIPT_SPEND redeems a script-locked note: runs the VM script, and proves
               the same combined balance+binding statement on the single
               (non-anonymous) input.

Statement builders below are shared verbatim between provers (wallet.py)
and verifiers (chain.py / aggregator.py) so both derive identical
Fiat–Shamir aux hashes.
"""
from __future__ import annotations

from .hashing import shake, encode, i2b
from .lattice import (
    Q, D, KDIM, G, G2, M_bind, M_comb, prove_or, prove_range,
    prove_range2, vecadd, vecsub, vecscale,
)


# --- sighash ----------------------------------------------------------------

def core(tx):
    """Canonical, non-witness fields of a transaction."""
    t = tx["type"]
    outs_pub = [[o["cm"], o.get("script_hash"), o["tag"]] for o in tx["outputs"]]
    if t == "MINT":
        return [b"MINT", tx["account"], tx["total"], outs_pub]
    if t == "SPEND":
        return [b"SPEND", tx["ring"], tx["nullifier"], tx["fee"], outs_pub]
    if t == "SCRIPT_SPEND":
        return [b"SS", tx["input_cm"], tx["input_tag"], tx["script"],
                tx["nullifier"], tx["fee"], outs_pub]
    if t == "SWAP":
        return [b"SWAP", tx["in1"], tx["pool_in"], tx["nfs"], tx["fee"],
                outs_pub]
    if t == "MINT2":
        return [b"MINT2", tx["account"], tx["total1"], tx["total2"],
                outs_pub]
    raise ValueError(f"unknown tx type {t}")


def sighash(tx) -> bytes:
    return shake(b"TX-SIGHASH", encode(core(tx)), outlen=32)


# --- statement targets (prover and verifier both use these) ------------------

def _out_sum(outputs):
    acc = [0] * KDIM
    for o in outputs:
        acc = vecadd(acc, [c % Q for c in o["cm"]])
    return acc


def mint_total_target(outputs, total):
    """Σ output commitments − total·G  (opens to 0 iff Σv = total)."""
    return vecsub(_out_sum(outputs), vecscale(total, G))


def ring_balance_targets(ring, outputs, fee):
    """Per-ring-member balance vectors C_i − ΣD − fee·G."""
    tail = vecadd(_out_sum(outputs), vecscale(fee, G))
    return [vecsub([c % Q for c in C], tail) for (C, T) in ring]


def ring_nf_targets(ring, nullifier):
    """Per-ring-member binding targets (T_i ‖ nf) for M_bind."""
    nf = [c % Q for c in nullifier]
    return [list(T) + nf for (C, T) in ring]


def ring_combined_targets(ring, outputs, fee, nullifier):
    """Per-ring-member COMBINED targets (balance ‖ T_i ‖ nf) for M_comb.

    One CDS OR-proof over these makes the balance branch and the
    nullifier-binding branch inseparable — they must hold for the SAME
    ring member (this is what closes the forged-nullifier re-spend)."""
    bal = ring_balance_targets(ring, outputs, fee)
    nf = [c % Q for c in nullifier]
    return [bal[i] + list(ring[i][1]) + nf for i in range(len(ring))]


def script_combined_target(input_cm, input_tag, outputs, fee, nullifier):
    """Combined target for a single-input script spend: balance ‖ T ‖ nf."""
    tail = vecadd(_out_sum(outputs), vecscale(fee, G))
    bal = vecsub([c % Q for c in input_cm], tail)
    return bal + [t % Q for t in input_tag] + [c % Q for c in nullifier]


def script_balance_target(input_cm, outputs, fee):
    """Legacy balance-only target (kept for tests/compat)."""
    tail = vecadd(_out_sum(outputs), vecscale(fee, G))
    return vecsub([c % Q for c in input_cm], tail)


# --- Fiat–Shamir aux derivations ---------------------------------------------

def out_aux(sh: bytes, out_index: int) -> bytes:
    return shake(b"OUT-AUX", sh, i2b(out_index))


# --- proof assembly helpers used by the wallet --------------------------------

def prove_output_ranges(tx, note_secrets) -> None:
    """Fill range proofs for each output (in place)."""
    sh = sighash(tx)
    for i, out in enumerate(tx["outputs"]):
        secret = note_secrets[i]
        out["range"] = prove_range(secret["v"], secret["r"], out_aux(sh, i))


def _spend_witness(x_bal, k, w):
    """Combined witness: (x_bal ‖ k ‖ [w]) — matches M_comb columns."""
    return list(x_bal) + list(k) + [w]


def prove_mint_total(tx, rs) -> None:
    sh = sighash(tx)
    target = mint_total_target(tx["outputs"], tx["total"])
    aux = shake(b"MINT-TOTAL", sh)
    x = [0] * D
    for r in rs:
        for j in range(D):
            x[j] += r[j]
    tx["total_proof"] = prove_or([target], 0, x, aux)


def prove_spend(tx, r_in, k, w, rs_out) -> None:
    """Build the COMBINED ring statement proof (balance + nullifier binding)."""
    sh = sighash(tx)
    targets = ring_combined_targets(tx["ring"], tx["outputs"], tx["fee"],
                                    tx["nullifier"])
    aux = shake(b"COMB-AUX", sh)
    x_bal = list(r_in)
    for r in rs_out:
        for j in range(D):
            x_bal[j] -= r[j]
    witness = _spend_witness(x_bal, k, w)
    tx["spend_proof"] = prove_or(targets, 0, witness, aux, M=M_comb)


def prove_script_spend(tx, r_in, k, w, rs_out) -> None:
    """Combined balance+binding proof for a single-input script spend."""
    sh = sighash(tx)
    target = script_combined_target(tx["input_cm"], tx["input_tag"],
                                    tx["outputs"], tx["fee"], tx["nullifier"])
    aux = shake(b"COMB-AUX", sh)
    x_bal = list(r_in)
    for r in rs_out:
        for j in range(D):
            x_bal[j] -= r[j]
    witness = _spend_witness(x_bal, k, w)
    tx["spend_proof"] = prove_or([target], 0, witness, aux, M=M_comb)




# --- SWAP (two-asset) statements ----------------------------------------------

def swap_conservation_target(tx) -> list:
    """in1 + pool_in − Σoutputs − fee·G   (opens to A·Δr iff BOTH asset
    flows conserve: the user's fill+change and the pool's delta balance)."""
    acc = [0] * KDIM
    for cm in (tx["in1"], tx["pool_in"]):
        acc = vecadd(acc, [c % Q for c in cm])
    for o in tx["outputs"]:
        acc = vecsub(acc, [c % Q for c in o["cm"]])
    return vecsub(acc, vecscale(tx["fee"], G))


def swap_binding_target(tag, nf) -> list:
    """T ‖ nf for the M_bind statement: A·k + w·G = T and B·k = nf —
    binds each spent note's nullifier to its published tag (v0.4
    construction; per-input for SWAP's NAMED inputs — no ring, so
    per-input binding proofs are sound as separate statements)."""
    return [t % Q for t in tag] + [c % Q for c in nf]


def swap_out_aux(sh: bytes, i: int) -> bytes:
    return shake(b"SWAP-OUT-AUX", sh, i2b(i))


# --- MINT2 (two-asset mint) -----------------------------------------------------

def mint2_total_target(outputs, total1: int, total2: int) -> list:
    """Σ output commitments − total1·G − total2·G2  (opens to A·Σr iff
    each asset's outputs sum to its declared total)."""
    acc = [0] * KDIM
    for o in outputs:
        acc = vecadd(acc, [c % Q for c in o["cm"]])
    return vecsub(vecsub(acc, vecscale(total1, G)),
                  vecscale(total2, G2))


def mint2_out_aux(sh: bytes, i: int) -> bytes:
    return shake(b"MINT2-OUT-AUX", sh, i2b(i))


def prove_mint2(tx, out_secrets) -> None:
    """Two-asset mint proofs: conservation over Σr + per-output range2."""
    sh = sighash(tx)
    target = mint2_total_target(tx["outputs"], tx["total1"], tx["total2"])
    x = [0] * D
    for s in out_secrets:
        for k in range(D):
            x[k] += s["r"][k]
    tx["total_proof"] = prove_or([target], 0, x, shake(b"MINT2-TOTAL", sh))
    for i, (out, s) in enumerate(zip(tx["outputs"], out_secrets)):
        out["range2"] = prove_range2(s["v1"], s["v2"], s["r"],
                                     mint2_out_aux(sh, i))


def prove_swap(tx, user_note, pool_secret, out_secrets) -> None:
    """Assemble all SWAP proofs in place: conservation + per-input
    nullifier binding (2 inputs: user note, pool note) + range2."""
    sh = sighash(tx)
    # conservation: Δr = r_user + r_pool − Σr_out
    x = list(user_note["r"])
    for k in range(D):
        x[k] += pool_secret["r"][k]
    for s in out_secrets:
        for k in range(D):
            x[k] -= s["r"][k]
    tx["conservation_proof"] = prove_or(
        [swap_conservation_target(tx)], 0, x, shake(b"SWAP-CONS", sh))
    # per-input nullifier binding (tag opened with (k,w), image B·k)
    tx["binding_proofs"] = []
    for note, tag, nf in (
            (user_note, tx["in1_tag"], tx["nfs"][0]),
            (pool_secret, tx["pool_tag"], tx["nfs"][1])):
        tgt = swap_binding_target(tag, nf)
        wtn = list(note["k"]) + [note["w"]]
        tx["binding_proofs"].append(
            prove_or([tgt], 0, wtn, shake(b"SWAP-BIND", sh), M=M_bind))
    # per-output two-asset range proofs
    for i, (out, s) in enumerate(zip(tx["outputs"], out_secrets)):
        out["range2"] = prove_range2(s["v1"], s["v2"], s["r"],
                                     swap_out_aux(sh, i))

def prove_exit_binding(tag, nullifier, k, w, aux: bytes):
    """Binding proof for an exit intent: nf = B·k with (k, w) opening T.

    Prevents the cross-tier double-spend where an exitant publishes a fake
    nullifier so the L2 side never sees the real one."""
    target = [t % Q for t in tag] + [c % Q for c in nullifier]
    witness = list(k) + [w]
    return prove_or([target], 0, witness, aux, M=M_bind)
