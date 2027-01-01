"""Toy-LWE KEM with a Fujisaki–Okamoto structure for note payload delivery.

Post-quantum key encapsulation in the demo: an actual (tiny-parameter)
Learning-With-Errors scheme, the same hardness family as ML-KEM (Kyber,
FIPS 203).  v0.6 restructures it from a bare PKE into a KEM with the
FO (Fujisaki–Okamoto) transform:

  encapsulate(pk):  m ← random 32B;  r = H(pk ‖ m);  ct₀ = LWE-Enc(pk, m; r);
                    K = H("key" ‖ m ‖ ct₀)
  decapsulate(sk):  m' = LWE-Dec(ct₀); re-encrypt with r' = H(pk ‖ m');
                    if ct₀' ≠ ct₀ → IMPLICIT REJECTION: K = H(reject ‖ sk ‖ ct₀)
                    (pseudorandom, indistinguishable — never an error signal)
  seal(pk, pt):     ct₀ ‖ (pt ⊕ Stream(K)) ‖ MAC(K, body)   — AEAD-shaped

The re-encryption check is what turns a malleable PKE into a CCA-secure
KEM; the MAC gives the payload layer ciphertext integrity.  Decapsulation
never fails loudly — wrong keys/AD produce deterministic garbage, which
the caller filters (MAGIC / tag check), so scanning leaks no information
about which key matched.

Honest labels (DESIGN.md §9.5): parameters are toy; there is no formal
FO proof here (correct decapsulation is exact, no failure probability to
analyse at these parameters — a deliberate divergence from Kyber's
ε-failure design); production would use ML-KEM-1024 + an AEAD for
exactly this role.  Kept dependency-free and lattice-flavoured end to end.
"""
from __future__ import annotations

import hmac
import os
import random

from .hashing import shake, encode


# --- constant-time helpers (C-level where possible) ----------------------------
# Triage (DESIGN.md §9.7): only SECRET-dependent timing matters, and it is
# THESE sites (decapsulation + MAC check) that touch secrets.  The helpers
# keep the FO re-encryption check and the MAC comparison from leaking the
# mismatch position — the classic KyberSlash-class timing site.

def ct_select(ok: bool, a: bytes, b: bytes) -> bytes:
    """Branchless byte-select: a if ok else b, by mask arithmetic — no
    data-dependent branch.  Equal-length inputs only (length is public)."""
    if len(a) != len(b):
        raise ValueError("ct_select: unequal lengths")
    m = -int(bool(ok)) & 0xFF
    return bytes((x & m) | (y & (~m & 0xFF)) for x, y in zip(a, b))


def ct_equal(a: bytes, b: bytes) -> bool:
    """Constant-time equality — C-level hmac.compare_digest."""
    return hmac.compare_digest(a, b)

QK = 65537        # prime modulus
KK = 4            # rows of A (length of c1)
DK = 12           # columns of A (length of r, pk, e)
BOUND = 2         # ∞-norm of encryption randomness r and errors e
SB = 512          # ∞-norm of the long-term secret s (see note below)
DELTA = 256        # step per plaintext byte
M_BYTES = 32       # encapsulated key material length

# Lesson learned the honest way: an earlier version drew the long-term
# secret s from ±2 in 4 coordinates — a 5^4 = 625-key space — and two
# *unrelated* demo wallets collided on one key, letting one decrypt the
# other's notes.  Long-term key material needs an astronomically large
# derivation space; s now ranges over ±512 (≈ 2^40), still "small" relative
# to QK, which is the property LWE actually relies on.  Decryption error
# terms are unaffected by |s| (the s·A product cancels exactly).


def _seed_matrix(seed: bytes, rows: int, cols: int):
    n = rows * cols
    raw = shake(b"KEM-PP", seed, outlen=n * 8)
    vals = [int.from_bytes(raw[i * 8 : (i + 1) * 8], "little") % QK for i in range(n)]
    return [vals[r * cols : (r + 1) * cols] for r in range(rows)]


A_KEM = _seed_matrix(b"quanta-kem-A-v1", KK, DK)
A_T = [[A_KEM[i][j] for i in range(KK)] for j in range(DK)]  # transpose

_SR = random.SystemRandom()


def _small(n):
    return [_SR.randint(-BOUND, BOUND) for _ in range(n)]


def _dot(a, b):
    return sum(a[i] * b[i] for i in range(len(a)))


def _r_from_seed(seed: bytes, n: int):
    """Deterministic small encryption randomness from a seed (n vectors)."""
    raw = shake(b"KEM-RSTREAM", seed, outlen=n * DK * 4)
    out = []
    for i in range(n):
        out.append([
            int.from_bytes(raw[(i * DK + j) * 4:(i * DK + j + 1) * 4], "little")
            % (2 * BOUND + 1) - BOUND
            for j in range(DK)
        ])
    return out


def _lwe_encrypt_bytes(pk, m: bytes, rstream):
    """Deterministic LWE encryption: per byte [c1(4) ‖ c2]."""
    cts = []
    for i, m_byte in enumerate(m):
        r = rstream[i]
        c1 = [sum(A_KEM[a][j] * r[j] for j in range(DK)) % QK for a in range(KK)]
        e2 = r[0] % (2 * BOUND + 1) - BOUND        # deterministic from r[0]
        c2 = (_dot(pk, r) + m_byte * DELTA + e2) % QK
        cts.extend(c1)
        cts.append(c2)
    return cts


def _lwe_decrypt_bytes(sk, cts) -> bytes:
    step = KK + 1
    if len(cts) != (len(cts) // step) * step or not cts:
        raise ValueError("bad ciphertext length")
    out = bytearray()
    for i in range(0, len(cts), step):
        c1 = cts[i:i + KK]
        c2 = cts[i + KK]
        v = (c2 - _dot(sk, c1)) % QK
        out.append(((v + DELTA // 2) // DELTA) % 256)
    return bytes(out)


class KemKey:
    """A toy-LWE keypair with FO-structured encapsulation."""

    def __init__(self, sk, pk):
        self.sk = sk
        self.pk = pk

    @classmethod
    def from_seed(cls, master: bytes, index: int):
        # secret s ∈ Z^KK (±SB), error e ∈ Z^DK (±BOUND), pk = A^T·s + e
        raw = shake(b"KEM-SK", master, index.to_bytes(4, "little"), outlen=KK * 4)
        s = [int.from_bytes(raw[i * 4 : (i + 1) * 4], "little") % (2 * SB + 1) - SB
             for i in range(KK)]
        eraw = shake(b"KEM-E", master, index.to_bytes(4, "little"), outlen=DK * 4)
        e = [int.from_bytes(eraw[i * 4 : (i + 1) * 4], "little") % (2 * BOUND + 1) - BOUND
             for i in range(DK)]
        pk = [(sum(A_T[i][j] * s[j] for j in range(KK)) + e[i]) % QK for i in range(DK)]
        return cls(s, pk)

    # ------------------------------------------------------------- KEM

    def encapsulate(self):
        """(ct₀, K) — sender side; uses only self.pk."""
        m = os.urandom(M_BYTES)
        seed = shake(b"KEM-R", encode(self.pk), m, outlen=32)
        rstream = _r_from_seed(seed, M_BYTES)
        ct0 = _lwe_encrypt_bytes(self.pk, m, rstream)
        K = shake(b"KEM-K", m, encode(ct0), outlen=32)
        return ct0, K

    def decapsulate(self, ct0):
        """K from ct₀ — FO re-encryption check with IMPLICIT rejection,
        BRANCHLESS: both keys are ALWAYS computed, the comparison is
        C-level constant-time, and the selection is by mask.  Tampered
        ct₀ and wrong-key decapsulation take the identical code path —
        enforced by executed-line-trace tests (test_ct.py).  Residual
        (documented): the LWE bigint arithmetic on secret m is
        value-dependent in pure Python — native core required (§9.7)."""
        m = _lwe_decrypt_bytes(self.sk, ct0)
        seed = shake(b"KEM-R", encode(self.pk), m, outlen=32)
        rstream = _r_from_seed(seed, M_BYTES)
        ct0_check = _lwe_encrypt_bytes(self.pk, m, rstream)
        ok = ct_equal(encode(ct0_check), encode(ct0))
        k_real = shake(b"KEM-K", m, encode(ct0), outlen=32)
        k_rej = shake(b"KEM-REJ", encode(self.sk), encode(ct0), outlen=32)
        return ct_select(ok, k_real, k_rej)


# --- AEAD-shaped payload layer -------------------------------------------------

def seal(pk, plaintext: bytes) -> bytes:
    """Encrypt an arbitrary payload to a public key: ct₀ ‖ body ‖ tag."""
    key = KemKey.__new__(KemKey)
    key.pk = pk
    key.sk = None
    ct0, K = key.encapsulate()
    pad = shake(b"KEM-STREAM", K, outlen=len(plaintext))
    body = bytes(a ^ b for a, b in zip(plaintext, pad))
    tag = shake(b"KEM-TAG", K, body, outlen=16)
    return encode([ct0, body, tag])


def open(kem: KemKey, blob: bytes) -> bytes | None:
    """Decrypt with a recipient key; None on any failure (tag mismatch,
    wrong key, malformed) — no distinguishable error events."""
    try:
        from .hashing import decode
        ct0, body, tag = decode(blob)
        if not isinstance(ct0, list) or not isinstance(body, bytes) \
                or not isinstance(tag, bytes) or len(tag) != 16:
            return None
        K = kem.decapsulate(ct0)
        check = shake(b"KEM-TAG", K, body, outlen=16)
        if not ct_equal(check, tag):   # constant-time compare; the
            return None                # valid/invalid branch is the output
        pad = shake(b"KEM-STREAM", K, outlen=len(body))
        return bytes(a ^ b for a, b in zip(body, pad))
    except Exception:
        return None
