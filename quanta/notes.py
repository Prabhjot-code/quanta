"""Shielded notes: commitments, nullifiers, encrypted payload delivery.

A note is the private analogue of a UTXO:
    value v (hidden)   committed as C = A·r + v·G          (lattice.py)
    nullifier seed     secret; nullifier = H(nf_seed)       prevents double spends
    script hash        optional smart-contract lock (P2SH-style)

The note *secret* (v, r, nf_seed, script_hash) is delivered to the recipient
inside the transaction encrypted under the recipient's toy-LWE public key
(their "address"); every wallet in the demo scans and decrypts outputs with
its own window of keys, Monero-style.
"""
from __future__ import annotations

import os

from .hashing import shake, encode, i2b
from .lattice import commit, small, matvec, B, D, BETA, KDIM, RANGE_BYTES
from .kem import KemKey

MAGIC = b"QNT1"


def _derive_k(nf_seed: bytes):
    """Per-note nullifier secret k — a small vector derived from the seed."""
    raw = shake(b"NF-K", nf_seed, outlen=D * 4)
    return [int.from_bytes(raw[i * 4 : (i + 1) * 4], "little")
            % (2 * BETA + 1) - BETA for i in range(D)]


def _derive_w(nf_seed: bytes) -> int:
    raw = shake(b"NF-W", nf_seed, outlen=4)
    return int.from_bytes(raw, "little") % (2 * BETA + 1) - BETA


def nf_secrets(nf_seed: bytes):
    """(k, w) — the per-note nullifier-opening secrets."""
    return _derive_k(nf_seed), _derive_w(nf_seed)


def nullifier_tag(nf_seed: bytes):
    """Public per-note tag T = A·k + w·G — pins k by SIS binding (Monero's
    one-time-public-key analogue).  Published with every note output."""
    k, w = nf_secrets(nf_seed)
    return commit(w, k)


def nullifier(nf_seed: bytes):
    """The nullifier ('key image'): nf = B·k — binds the spend to the note
    whose tag T opens with the same k.  Cannot be linked back to T without
    knowing k."""
    k, _w = nf_secrets(nf_seed)
    return matvec(B, k)


def _pack_r(r) -> bytes:
    """16 signed small entries -> 16 bytes (offset by BETA)."""
    return bytes(x + BETA for x in r)


def _unpack_r(b: bytes):
    if len(b) != D:
        raise ValueError("bad randomness length")
    return [x - BETA for x in b]


def payload_bytes(value: int, r, nf_seed: bytes, script_hash) -> bytes:
    parts = [MAGIC, value.to_bytes(RANGE_BYTES, "little"), _pack_r(r),
             nf_seed]
    parts.append(b"\x01" if script_hash is not None else b"\x00")
    if script_hash is not None:
        parts.append(script_hash)
    return b"".join(parts)


def encrypt_payload(kem_pk, value: int, r, nf_seed: bytes, script_hash=None):
    """Seal the note secret to a recipient's toy-LWE public key (KEM +
    stream + MAC — see kem.py)."""
    from .kem import seal
    return seal(kem_pk, payload_bytes(value, r, nf_seed, script_hash))


def try_decrypt_payload(window_sks, blob):
    """Try every window key; return the note secret dict or None.  Wrong
    keys hit implicit rejection (pseudorandom K → tag mismatch), which is
    indistinguishable from garbage — no oracle about which key matched."""
    from .kem import open as kem_open
    for kem in window_sks:
        plain = kem_open(kem, blob)
        if plain is None:
            continue
        if len(plain) < 4 + RANGE_BYTES + D + 32 + 1 \
                or not plain.startswith(MAGIC):
            continue
        pos = 4
        value = int.from_bytes(plain[pos : pos + RANGE_BYTES], "little")
        pos += RANGE_BYTES
        r = _unpack_r(plain[pos : pos + D])
        pos += D
        nf_seed = plain[pos : pos + 32]
        pos += 32
        flag = plain[pos]
        pos += 1
        script_hash = plain[pos : pos + 32] if flag == 1 else None
        k, w = nf_secrets(nf_seed)
        return {"v": value, "r": r, "nf_seed": nf_seed, "k": k, "w": w,
                "script_hash": script_hash}
    return None


def create_note_secret(value: int, script_hash=None):
    """Generate fresh note secrets (value stays uncommitted until the tx)."""
    r = small(D)
    nf_seed = os.urandom(32)
    k, w = nf_secrets(nf_seed)
    return {"v": value, "r": r, "nf_seed": nf_seed, "k": k, "w": w,
            "script_hash": script_hash}
