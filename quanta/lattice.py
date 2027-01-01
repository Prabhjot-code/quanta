"""Lattice-style (SIS/Ajtai) commitments + zero-knowledge sigma protocols.

THE CORE PRIVACY MATH OF QUANTA (toy parameters, demonstration only).

Commitments
    C = A·r + v·G   (mod q),   A ∈ Z_q^{k×d} public random, G ∈ Z_q^k public,
    r ∈ Z^d with |r_i| <= BETA, value v ∈ [0, 2^RANGE_BITS).
    * binding  — finding a second short opening is an SIS instance,
    * hiding   — A·r masks v,
    * homomorphic — commitments add: C1 + C2 commits to v1 + v2.

Sigma protocols (Fiat–Shamir, small challenges, rejection sampling)
    prove_or / verify_or — an OR-proof (CDS-style disjunction) over statements
        "I know a short x with A·x ≡ target_i (mod q)".
        Used for:
          * ring spending: one branch per ring decoy; each branch's target is
            the balance-consistency vector  C_i − ΣD_j − fee·G.  Only the
            honestly-spent note satisfies its branch, so the network learns
            *that* balance is conserved without learning which note or amount.
          * range proofs: per-bit branches for b ∈ {0,1} plus a sum relation,
            proving 0 <= v < 2^RANGE_BITS without revealing v.
    Soundness error is governed by the challenge space size (2·ETA+1 = 15)
    compounded over REPS independent repetitions; witnesses are bounded so
    that extraction yields short vectors (SIS-hard to fake).  See DESIGN.md
    for the honest analysis and why production parameters are much larger.
"""
from __future__ import annotations

import os
import random

from .hashing import shake, i2b, b2i, encode

# --- parameter profiles -------------------------------------------------------
# "demo": readable, fast — the default for tests/demos.
# "prod": production-grade SOUNDNESS ERROR, wider dimensions, and a 12-bit
#         value range (select with QUANTA_PROFILE=prod before importing
#         quanta).  GAMMA is sized so the range *sum* proof's witness
#         (|rsum − r| ≤ BETA·(2^RANGE_BITS−1), forced challenge ≤ 2·ETA)
#         still fits with rejection-sampling headroom.  The lattice SIS
#         dimensions remain demonstration-scale — see DESIGN.md §9a.
PROFILES = {
    "demo": dict(D=16, KDIM=5, BETA=4, GAMMA=136_000, ETA=7, REPS=4,
                RANGE_BITS=8),
    "prod": dict(D=32, KDIM=12, BETA=8, GAMMA=300_000_000, ETA=1023, REPS=6,
                 RANGE_BITS=12),
}
PROFILE_NAME = os.environ.get("QUANTA_PROFILE", "demo")
# Fail-loud (audit-hardened v0.9.1): an invalid profile must ABORT —
# parameters are consensus-critical; silently defaulting to "demo"
# would fork a node that typo'd its config.
if PROFILE_NAME not in PROFILES:
    raise ImportError(
        f"QUANTA_PROFILE={PROFILE_NAME!r} is not a valid profile "
        f"(valid: {sorted(PROFILES)}) — refusing to guess")
_p = PROFILES[PROFILE_NAME]

# --- public parameters (profile-selected) ------------------------------------
Q = (1 << 61) - 1          # Mersenne prime modulus (both profiles)
D = _p["D"]                # dimension of witness/randomness vectors
KDIM = _p["KDIM"]          # commitment output dimension
BETA = _p["BETA"]          # ∞-norm bound on commitment randomness
GAMMA = _p["GAMMA"]        # ∞-norm bound published in proofs (verifier bound)
ETA = _p["ETA"]            # challenge e ∈ [-ETA, ETA]
REPS = _p["REPS"]          # parallel repetitions of each sigma protocol
RANGE_BITS = _p["RANGE_BITS"]   # per-note value range bits
RANGE_BYTES = (RANGE_BITS + 7) // 8
MAX_VALUE = (1 << RANGE_BITS) - 1
MAX_FEE = 255

_D_FS = b"SIGMA-FS"


def _seed_matrix(seed: bytes, rows: int, cols: int):
    n = rows * cols
    raw = shake(b"PUBLIC-PARAMS", seed, outlen=n * 8)
    vals = [int.from_bytes(raw[i * 8 : (i + 1) * 8], "little") % Q for i in range(n)]
    return [vals[r * cols : (r + 1) * cols] for r in range(rows)]


A = _seed_matrix(b"quanta-pp-A-v1", KDIM, D)      # commitment matrix
B = _seed_matrix(b"quanta-pp-B-v1", KDIM, D)      # nullifier-image matrix
G = _seed_matrix(b"quanta-pp-G-v1", 1, KDIM)[0]   # public generator vector

# --- derived statement matrices ------------------------------------------------
# M_bind proves, with ONE witness (k ‖ w):
#     A·k + w·G = T   (opens the note's public nullifier tag)
#     B·k     = nf    (the published nullifier is the image of the SAME k)
# i.e. the nullifier is bound to the spent note Monero-style: the tag pins
# k (SIS-binding), the image publishes B·k, and no one can link T ↔ nf
# without knowing k.  This closes the forged-nullifier re-spend hole.
M_bind = [A[j] + [G[j]] for j in range(KDIM)] \
       + [B[j] + [0] for j in range(KDIM)]          # 2·KDIM × (D+1)

# M_comb stacks the balance relation with the binding relations so that ONE
# CDS OR-proof covers the conjunction — the balance branch and the
# nullifier branch cannot be satisfied by different ring members:
#     A·x_bal = C_i − ΣD − fee·G      (balance, matrix A)
#     A·k + w·G = T_i                 (tag opening)
#     B·k = nf                        (nullifier image)
M_comb = [A[j] + [0] * (D + 1) for j in range(KDIM)] \
       + [[0] * D + M_bind[j] for j in range(2 * KDIM)]   # 3·KDIM × (2D+1)

_SR = random.SystemRandom()


def small(n: int, bound: int = BETA):
    return [_SR.randint(-bound, bound) for _ in range(n)]


def uni(n: int, bound: int = GAMMA):
    return [_SR.randint(-bound, bound) for _ in range(n)]


# --- vector / matrix arithmetic (mod Q) -------------------------------------

def matvec(M, v):
    return [sum(M[i][j] * v[j] for j in range(len(v))) % Q for i in range(len(M))]


def vecadd(a, b):
    return [(a[i] + b[i]) % Q for i in range(len(a))]


def vecsub(a, b):
    return [(a[i] - b[i]) % Q for i in range(len(a))]


def vecscale(s: int, v):
    return [(s * x) % Q for x in v]


def _signed(x: int) -> int:
    x %= Q
    return x - Q if x > Q // 2 else x


def vecnorm_inf(v) -> int:
    """Infinity norm of a vector of mod-Q residues, using signed reps.

    VERIFIER path only — public data, harmless timing (§9.7 triage)."""
    return max(abs(_signed(x)) for x in v)


def _ct_exceeds(v, bound: int) -> bool:
    """Branchless ∞-norm test for SECRET witnesses: True iff any |v_i| > bound.

    Accepts mod-Q residues OR plain ints (uses the signed representative,
    like vecnorm_inf).  Accumulates an overflow flag with sign-extended
    shifts — no early exit, no per-entry comparison branch (vecnorm_inf's
    max() short-circuits).  Safe for |operands| < 2^63 (all Quanta
    parameters qualify).  The final accept/retry decision on the RESULT is
    by design: rejection retry counts are secret-independent when
    sampling is done right."""
    bad = 0
    for x in v:
        bad |= (bound - abs(_signed(x))) >> 63   # -1 iff |x| > bound
    return bad != 0


def commit(value: int, r) -> list:
    """Homomorphic commitment to `value` with randomness vector `r`."""
    c = matvec(A, r)
    return [(c[i] + value * G[i]) % Q for i in range(KDIM)]


G2 = _seed_matrix(b"quanta-pp-G2-v1", 1, KDIM)[0]   # second generator


def commit2(v1: int, v2: int, r) -> list:
    """Two-asset homomorphic commitment: C = A·r + v1·G + v2·G2 with a
    SECOND public generator G2 (random public vector — linearly
    independent from G over Z_q with probability 1 − q⁻¹).  Homomorphic
    in BOTH values.

    Asset-swap conservation makes the value terms CANCEL:
        C_in − ΣC_out − C_poolΔ = A·(r_in − Σr_out − r_poolΔ)
    because (v1, v2) flow in and out equally — so the swap-conservation
    statement has the SAME shape as single-asset balance (pure A·x, the
    existing prove_or machinery), with no value coordinates at all.
    Binding: two independent generators pin BOTH values in an opening
    (a conflicting opening yields a short G↔G2 relation ⇒ SIS); hiding
    as before via A·r."""
    c = matvec(A, r)
    return [(c[i] + v1 * G[i] + v2 * G2[i]) % Q for i in range(KDIM)]


# value-opening matrices for two-asset range proofs (see prove_range2):
#   M_val1: A·x + v1·G   = C − Σ2^i·ci^{(1)}   (asset-1 in range)
#   M_val2: A·x + v2·G2  = C − Σ2^i·ci^{(2)}   (asset-2 in range)
M_val1 = [A[j] + [G[j]] for j in range(KDIM)]          # KDIM × (D+1)
M_val2 = [A[j] + [G2[j]] for j in range(KDIM)]         # KDIM × (D+1)


# --- two-asset range proof ----------------------------------------------------
# proof = {"c1": [bit commitments under G], "c2": [bit commitments under G2],
#          "bits1": [OR-proofs], "bits2": [OR-proofs],
#          "sum1": bind-style proof, "sum2": bind-style proof}
#
# Soundness shape (per output note C = A·r + v1·G + v2·G2):
#   * per-bit: c^{(1)}_i = A·r_i + b_i·G  (single-asset bit commit, G);
#              OR-proof over targets [c, c − G] pins b_i ∈ {0,1}
#   * per-bit: c^{(2)}_i = A·s_i + b_i·G2; OR targets [c, c − G2]
#   * sum1:   A·x + v2·G2 = C − Σ2^i c^{(1)}_i  with x = r − Σ2^i r_i
#             (M_val2 statement: pins v1's bit-sum AND v2 together)
#   * sum2:   A·y + v1·G  = C − Σ2^i c^{(2)}_i  with y = r − Σ2^i s_i
#             (M_val1 statement)
# Together: v1, v2 ∈ [0, 2^RANGE_BITS), amounts stay hidden.

def prove_range2(v1: int, v2: int, r, aux: bytes):
    if not (0 <= v1 <= MAX_VALUE and 0 <= v2 <= MAX_VALUE):
        raise ValueError("two-asset values outside demo range")
    bits1 = [(v1 >> i) & 1 for i in range(RANGE_BITS)]
    bits2 = [(v2 >> i) & 1 for i in range(RANGE_BITS)]
    c1s, c2s, p1s, p2s = [], [], [], []
    rsum1 = [0] * D
    rsum2 = [0] * D
    for i in range(RANGE_BITS):
        aux_i = shake(b"R2-BIT", aux, i2b(i), b"\x01")
        ri = small(D)
        c1s.append(commit(bits1[i], ri))
        p1s.append(prove_or([c1s[-1], vecsub(c1s[-1], G)],
                            bits1[i], ri, aux_i))
        for k in range(D):
            rsum1[k] += (1 << i) * ri[k]
        aux_j = shake(b"R2-BIT", aux, i2b(i), b"\x02")
        si = small(D)
        c2s.append(commit2(0, bits2[i], si))
        p2s.append(prove_or([c2s[-1], vecsub(c2s[-1], G2)],
                             bits2[i], si, aux_j))
        for k in range(D):
            rsum2[k] += (1 << i) * si[k]
    C = commit2(v1, v2, r)
    # sum1: A·x + v2·G2 = C − Σ2^i c1_i,  x = r − Σ2^i r_i
    T1 = vecsub([c % Q for c in C], _weighted2(c1s))
    x1 = [r[k] - rsum1[k] for k in range(D)]
    sum1 = prove_or([T1], 0, x1 + [v2], shake(b"R2-SUM1", aux), M=M_val2)
    # sum2: A·y + v1·G = C − Σ2^i c2_i,  y = r − Σ2^i s_i
    T2 = vecsub([c % Q for c in C], _weighted2(c2s))
    x2 = [r[k] - rsum2[k] for k in range(D)]
    sum2 = prove_or([T2], 0, x2 + [v1], shake(b"R2-SUM2", aux), M=M_val1)
    return {"c1": c1s, "c2": c2s, "bits1": p1s, "bits2": p2s,
            "sum1": sum1, "sum2": sum2}


def _weighted2(cms):
    acc = [0] * KDIM
    for i, cm in enumerate(cms):
        for k in range(KDIM):
            acc[k] = (acc[k] + (1 << i) * (cm[k] % Q)) % Q
    return acc


def verify_range2(proof, C, aux: bytes) -> bool:
    try:
        c1s, c2s = proof["c1"], proof["c2"]
        p1s, p2s = proof["bits1"], proof["bits2"]
        if len(c1s) != RANGE_BITS or len(c2s) != RANGE_BITS:
            return False
        for i in range(RANGE_BITS):
            a1 = shake(b"R2-BIT", aux, i2b(i), b"\x01")
            if not verify_or(p1s[i], [c1s[i], vecsub(c1s[i], G)], a1):
                return False
            a2 = shake(b"R2-BIT", aux, i2b(i), b"\x02")
            if not verify_or(p2s[i], [c2s[i], vecsub(c2s[i], G2)], a2):
                return False
        T1 = vecsub([c % Q for c in C], _weighted2(c1s))
        if not verify_or(proof["sum1"], [T1], shake(b"R2-SUM1", aux),
                         M=M_val2):
            return False
        T2 = vecsub([c % Q for c in C], _weighted2(c2s))
        if not verify_or(proof["sum2"], [T2], shake(b"R2-SUM2", aux),
                         M=M_val1):
            return False
        return True
    except Exception:
        return False


# --- Fiat–Shamir challenge --------------------------------------------------

def fs_challenge(aux: bytes, rep: int, tlist) -> int:
    h = shake(_D_FS, aux, i2b(rep), encode(tlist), outlen=8)
    return b2i(h) % (2 * ETA + 1) - ETA


# --- OR-proof (CDS disjunction) over "M·x ≡ target (mod q)" ----------------
# proof = [ [tlist, es, zlist], ... ]  per repetition.

def prove_or(targets, real_idx: int, x, aux: bytes, M=None):
    """Prove knowledge of a short x with M·x ≡ targets[real_idx] (mod Q).

    `targets` — list of vectors (mod-Q residues), each of length rows(M).
    `x`       — the short witness satisfying the real branch.
    `M`       — statement matrix (default: A).
    """
    M = M or A
    DW = len(M[0])
    tgs = [[v % Q for v in t] for t in targets]
    if matvec(M, x) != tgs[real_idx]:
        raise ValueError("witness does not satisfy its statement")
    N = len(targets)
    xnorm = max(abs(xi) for xi in x)
    proof = []
    for rep in range(REPS):
        for _attempt in range(1000):
            e_f, z_f, t = {}, {}, {}
            for i in range(N):
                if i != real_idx:
                    e_f[i] = _SR.randint(-ETA, ETA)
                    z_f[i] = uni(DW)
                    t[i] = vecsub(matvec(M, z_f[i]), vecscale(e_f[i], tgs[i]))
            y = uni(DW, bound=GAMMA // 2)
            t[real_idx] = matvec(M, y)
            tlist = [t[i] for i in range(N)]
            e = fs_challenge(aux, rep, tlist)
            e_real = e - sum(e_f.values())            # forced, may exceed ±ETA
            z_real = [(y[k] + e_real * x[k]) % Q for k in range(DW)]
            # rejection sampling: keep z within the verifier bound GAMMA.
            # Secret witness z — branchless norm check (_ct_exceeds); the
            # accept/retry branch on the RESULT is by design (retry counts
            # are secret-independent when sampling is done right).
            slack = abs(e_real) * xnorm
            if not _ct_exceeds(z_real, GAMMA - slack):
                es = [e_f[i] if i != real_idx else e_real for i in range(N)]
                zs = [z_f[i] if i != real_idx else z_real for i in range(N)]
                proof.append([tlist, es, zs])
                break
        else:
            raise RuntimeError("prove_or: rejection sampling failed (params?)")
    return proof


def verify_or(proof, targets, aux: bytes, M=None) -> bool:
    M = M or A
    DW, RW = len(M[0]), len(M)
    tgs = [[v % Q for v in t] for t in targets]
    N = len(tgs)
    if len(proof) != REPS:
        return False
    for rep, entry in enumerate(proof):
        tlist, es, zs = entry
        if len(tlist) != N or len(es) != N or len(zs) != N:
            return False
        e = fs_challenge(aux, rep, tlist)
        if sum(es) % Q != e % Q:
            return False
        for i in range(N):
            if len(zs[i]) != DW or len(tlist[i]) != RW:
                return False
            if vecnorm_inf(zs[i]) > GAMMA:
                return False
            lhs = matvec(M, zs[i])
            rhs = vecadd(tlist[i], vecscale(es[i], tgs[i]))
            if lhs != rhs:
                return False
    return True


# --- batch verification -------------------------------------------------------
#
# All sigma equations of a whole aggregation window, verified with ONE
# matrix-vector product instead of thousands:
#     per instance/rep/branch:   A·z ≡ t + e·C   (mod q)
# combined with FS-derived random coefficients α:
#     A·(Σ α_j z_j) ≡ Σ α_j (t_j + e_j·C_j)  (mod q)
# Schwartz–Zippel: any false equation survives with probability ≤ #bad/q.
# The norm-bound and challenge-consistency checks stay per-instance (cheap);
# only the expensive linear checks are folded together.  This is the
# aggregator's per-window verification engine.

def _collect_equations(proof, targets, aux: bytes, M=None):
    """Structural + challenge + norm checks; returns equation tuples."""
    try:
        M = M or A
        DW, RW = len(M[0]), len(M)
        tgs = [[v % Q for v in t] for t in targets]
        N = len(tgs)
        if not isinstance(proof, list) or len(proof) != REPS:
            return None
        eqs = []
        for rep, entry in enumerate(proof):
            tlist, es, zs = entry
            e = fs_challenge(aux, rep, tlist)
            if len(tlist) != N or len(es) != N or len(zs) != N:
                return None
            if sum(es) % Q != e % Q:
                return None
            for i in range(N):
                z = zs[i]
                if len(z) != DW or len(tlist[i]) != RW:
                    return None
                if vecnorm_inf(z) > GAMMA:
                    return None
                eqs.append((z, tlist[i], es[i], tgs[i]))
        return eqs
    except Exception:
        return None


def batch_verify_or(items) -> bool:
    """items: list of (proof, targets, aux[, M]) — one folded linear check
    PER STATEMENT MATRIX (equations over different matrices fold into
    separate combined checks; every group must pass)."""
    try:
        groups = {}                      # id(M) -> (M, [equations])
        pub = []
        for item in items:
            proof, targets, aux = item[0], item[1], item[2]
            M = item[3] if len(item) > 3 else A
            eqs = _collect_equations(proof, targets, aux, M)
            if eqs is None:
                return False
            if id(M) in groups:
                groups[id(M)][1].extend(eqs)
            else:
                groups[id(M)] = (M, list(eqs))
            pub.append([targets, [[entry[0], entry[1]] for entry in proof]])
        if not groups:
            return True
        # one α per EQUATION, from a transcript hash over all public data,
        # assigned in collection order (stable across groups)
        total = sum(len(eqs) for (_, eqs) in groups.values())
        stream = shake(b"BATCH-ALPHA", encode(pub), outlen=16 * max(total, 1))
        alphas = [int.from_bytes(stream[i * 16 : (i + 1) * 16], "little") % Q
                  for i in range(total)]
        # fold each matrix-group into ONE equation:  M·(Σ α z) ≡ Σ α (t + e·C)
        idx = 0
        for M, eqs in groups.values():
            DW, RW = len(M[0]), len(M)
            Z = [0] * DW
            R = [0] * RW
            for (z, t, e, C) in eqs:
                alpha = alphas[idx]
                idx += 1
                for k in range(DW):
                    Z[k] += alpha * z[k]
                for k in range(RW):
                    R[k] = (R[k] + alpha * ((t[k] + e * C[k]) % Q)) % Q
            AZ = matvec(M, [zi % Q for zi in Z])
            if AZ != R:
                return False
        return True
    except Exception:
        return False


# --- range proof ------------------------------------------------------------
# proof = {"cms": [bit commitments], "bits": [OR-proofs], "sum": OR-proof}

def prove_range(value: int, r, aux: bytes):
    if not (0 <= value <= MAX_VALUE):
        raise ValueError(f"value {value} outside demo range [0, {MAX_VALUE}]")
    bits = [(value >> i) & 1 for i in range(RANGE_BITS)]
    cms, bit_proofs = [], []
    rsum = [0] * D
    for i, b in enumerate(bits):
        ri = small(D)
        cm = commit(b, ri)
        bit_aux = shake(b"RANGE-BIT", aux, i2b(i))
        bit_proofs.append(prove_or([cm, vecsub(cm, G)], b, ri, bit_aux))
        for k in range(D):
            rsum[k] += (1 << i) * ri[k]
        cms.append(cm)
    C = commit(value, r)
    T = vecsub(_weighted_sum(cms), C)
    x = [rsum[k] - r[k] for k in range(D)]
    sum_proof = prove_or([T], 0, x, shake(b"RANGE-SUM", aux))
    return {"cms": cms, "bits": bit_proofs, "sum": sum_proof}


def range_proof_items(proof, C, aux: bytes):
    """Decompose a range proof into its (or_proof, targets, aux) triples.

    Used by verify_range (sequential) and by the aggregator's window batch
    verification (one combined linear equation over everything).
    """
    try:
        cms, bit_proofs, sum_proof = (
            proof["cms"], proof["bits"], proof["sum"]
        )
    except (KeyError, TypeError, IndexError):
        return None
    if len(cms) != RANGE_BITS or len(bit_proofs) != RANGE_BITS:
        return None
    items = []
    for i in range(RANGE_BITS):
        bit_aux = shake(b"RANGE-BIT", aux, i2b(i))
        items.append((bit_proofs[i], [cms[i], vecsub(cms[i], G)], bit_aux))
    T = vecsub(_weighted_sum(cms), [c % Q for c in C])
    items.append((sum_proof, [T], shake(b"RANGE-SUM", aux)))
    return items


def verify_range(proof, C, aux: bytes) -> bool:
    items = range_proof_items(proof, C, aux)
    if items is None:
        return False
    return all(verify_or(p, t, a) for (p, t, a) in items)


def _weighted_sum(cms):
    acc = [0] * KDIM
    for i, cm in enumerate(cms):
        for k in range(KDIM):
            acc[k] = (acc[k] + (1 << i) * (cm[k] % Q)) % Q
    return acc
