"""Side-channel audit registry (DESIGN.md §9.7): every function tagged.

Triage principle: only SECRET-dependent timing matters.  Verification,
consensus, and tree paths handle public data only and need no
constant-time guarantee.  This registry is the machine-checkable form of
that audit — test_ct.py enforces that every hardened entry still contains
its mitigation markers (a regression fails CI) and that the hardened set
is branch-leak-free by construction: executed-line traces are IDENTICAL
for honest vs tampered inputs (the deterministic, Python-feasible analog
of ctgrind — no timing statistics, no CI flakiness).

Print the report:  python -m quanta.ct_audit
"""
from __future__ import annotations

import importlib

# --- secret-touching sites ---------------------------------------------------
# hardened=True  → mitigation markers enforced in CI (test_ct.py)
# hardened=False → documented; no Python-level mitigation applies (either
#                  C-level already, or local-only, or native-core-bound)

SECRET_TOUCHING = [
    dict(
        fn="quanta.kem:KemKey.decapsulate", hardened=True,
        markers=["ct_equal", "ct_select"],
        why="FO re-encryption check over the secret key — the classic "
            "KyberSlash-class timing site",
        residual="value-dependent bigint timing on secret m (LWE "
                 "arithmetic) — native core required",
    ),
    dict(
        fn="quanta.kem:open", hardened=True,
        markers=["ct_equal"],
        why="MAC tag check on a key-derived tag",
        residual="valid/invalid branch is the output bit itself; the "
                 "comparison is constant-time",
    ),
    dict(
        fn="quanta.lattice:prove_or", hardened=True,
        markers=["_ct_exceeds"],
        why="secret witnesses (z, x, y) in rejection sampling",
        residual="secret bigint arithmetic — native core; retry counts "
                 "are secret-independent by design",
    ),
    dict(
        fn="quanta.notes:try_decrypt_payload", hardened=False, markers=[],
        why="local decryption oracle (wallet scanning)",
        note="implicit rejection is branchless inside kem.decapsulate; "
             "scanning is local-only — never expose it as a per-ciphertext "
             "network service (oracle removal, §9.7)",
    ),
    dict(
        fn="quanta.notes:nf_secrets", hardened=False, markers=[],
        why="SHAKE over secret seeds",
        note="C-level hash — opaque, no Python-level secret branches",
    ),
    dict(
        fn="quanta.lattice:small", hardened=False, markers=[],
        why="draws the secrets themselves",
        note="SystemRandom — timing not secret-dependent",
    ),
    dict(
        fn="quanta.wallet:Wallet.scan", hardened=False, markers=[],
        why="local scanning loop",
        note="runs locally; per-output decryption uses the branchless "
             "decapsulate; keep it that way",
    ),
]

# --- public-data-only paths (no constant-time requirement) -------------------
PUBLIC_ONLY = [
    "quanta.lattice:verify_or            (proofs + statements are public)",
    "quanta.lattice:batch_verify_or      (fold over public equations)",
    "quanta.lattice:vecnorm_inf          (verifier path — public z)",
    "quanta.lattice:verify_range         (public commitments)",
    "quanta.hashing                     (SHAKE + canonical encoding)",
    "quanta.notetree / nulltree         (membership trees over public data)",
    "quanta.chain:Ledger.validate        (public tx validation)",
    "quanta.aggregator                   (public window verification)",
    "quanta.settlement:SettlementChain.finalize / audit (public roots)",
    "quanta.vm:run                       (public scripts)",
    "quanta.sig / sphincs:verify         (public keys, messages, sigs)",
    "quanta.wots:wots_pk_from_sig        (chain lengths follow the PUBLIC",
    "                                     message digest — not secret)",
    "quanta.merkle:merkle_verify         (public hashes)",
]


def _resolve(path: str):
    mod, qual = path.split(":")
    obj = importlib.import_module(mod)
    for part in qual.split("."):
        obj = getattr(obj, part)
    return obj


def audit_report():
    lines = ["Quanta side-channel audit (§9.7 triage: secret timing only)",
             "=" * 64,
             "SECRET-TOUCHING (requires hardening):"]
    for e in SECRET_TOUCHING:
        status = "hardened" if e["hardened"] else "documented"
        lines.append(f"  {e['fn']:<40} [{status}]")
        lines.append(f"      why: {e['why']}")
        if e.get("residual"):
            lines.append(f"      residual: {e['residual']}")
        if e.get("note"):
            lines.append(f"      note: {e['note']}")
    lines += ["", "PUBLIC-DATA ONLY (no constant-time requirement):"]
    lines += [f"  {p}" for p in PUBLIC_ONLY]
    return lines


def masked_matvec(M, s, shares: int = 2):
    """First-order MASKING demo (§9.7 mitigation): split s = Σ shares and
    compute each share's matrix-vector product separately, then sum.

    Linear arithmetic makes masking cheap here; each share's timing
    carries no information about s individually.  The real countermeasure
    belongs in the native core, where shares are also memory-isolated —
    in Python this demonstrates the pattern, not the guarantee."""
    from .lattice import matvec, Q
    import random as _random

    rng = _random.SystemRandom()
    n = len(s)
    residual = [x % Q for x in s]
    acc = None
    for i in range(shares):
        if i < shares - 1:
            share = [rng.randrange(Q) for _ in range(n)]
            residual = [(residual[j] - share[j]) % Q for j in range(n)]
        else:
            share = residual
        r = matvec(M, share)
        acc = r if acc is None else \
            [(acc[j] + r[j]) % Q for j in range(len(r))]
    return acc


if __name__ == "__main__":
    print("\n".join(audit_report()))
