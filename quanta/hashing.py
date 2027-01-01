"""Domain-separated XOF hashing and canonical serialization.

Everything in Quanta is derived from one extendable-output hash function,
selected by the QUANTA_HASH environment variable:

  * "shake" (default) — SHAKE256 (Keccak): Grover attacks it only
    quadratically, so 256-bit outputs keep >=128-bit PQ security margins.
    Pure stdlib — the dependency-free default.
  * "blake3" — BLAKE3 (Alephium's PoW hash, also PQ-symmetric): needs the
    third-party `blake3` package; changes EVERY hash in the system, so it
    is consensus-critical — a chain runs entirely on one backend, and the
    import fails LOUDLY if the package is missing rather than silently
    falling back (silent fallback would split consensus).

Domain separation is enforced on every call so that hashes used for
different purposes can never be confused for one another — the input
formatting is shared by both backends.
"""
from __future__ import annotations

import os

PROTOCOL = b"QUANTA-v1"

# Fail-loud configuration (audit-hardened v0.9.1, à la go-clatter's
# fail-closed guards): an invalid backend must ABORT, not silently fall
# back — the hash backend is consensus-critical, and a silent fallback
# would split consensus between differently-configured nodes.
_BACKEND = os.environ.get("QUANTA_HASH", "shake")
if _BACKEND not in ("shake", "blake3"):
    raise ImportError(
        f"QUANTA_HASH={_BACKEND!r} is not a valid hash backend "
        f"(valid: shake, blake3) — refusing to guess")

if _BACKEND == "blake3":
    try:
        import blake3 as _blake3_mod
    except ImportError as _e:
        raise ImportError(
            "QUANTA_HASH=blake3 requires the 'blake3' package "
            "(pip install blake3) — refusing to silently fall back to "
            "shake: the backend is consensus-critical") from _e

    def _new_xof():
        return _blake3_mod.blake3()
else:
    import hashlib

    def _new_xof():
        return hashlib.shake_256()


def xof_name() -> str:
    return _BACKEND


def shake(domain: bytes, *parts: bytes, outlen: int = 32) -> bytes:
    """Backend XOF over `domain` and length-prefixed `parts`."""
    h = _new_xof()
    h.update(PROTOCOL + b"|" + domain + b"||")
    for p in parts:
        h.update(len(p).to_bytes(8, "little"))
        h.update(p)
    return h.digest(outlen)


def i2b(x: int, n: int = 8) -> bytes:
    """Encode a non-negative integer as little-endian bytes."""
    if x < 0:
        raise ValueError("i2b expects non-negative integers")
    return x.to_bytes(n, "little")


def b2i(b: bytes) -> int:
    return int.from_bytes(b, "little")


# ---------------------------------------------------------------------------
# Canonical tagged encoding, used for transcript hashing / sighashes.
# Types: int (2's complement, 8 bytes), bytes, list, None.
# ---------------------------------------------------------------------------

_TAG_INT = 1
_TAG_BYTES = 2
_TAG_LIST = 3
_TAG_NONE = 4


def encode(obj) -> bytes:
    if isinstance(obj, bool):
        raise TypeError("booleans not supported; use ints")
    if isinstance(obj, int):
        return (
            bytes([_TAG_INT])
            + (obj & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
        )
    if isinstance(obj, (bytes, bytearray)):
        b = bytes(obj)
        return bytes([_TAG_BYTES]) + len(b).to_bytes(4, "little") + b
    if isinstance(obj, (list, tuple)):
        out = [bytes([_TAG_LIST]) + len(obj).to_bytes(4, "little")]
        for item in obj:
            out.append(encode(item))
        return b"".join(out)
    if obj is None:
        return bytes([_TAG_NONE])
    raise TypeError(f"cannot canonically encode {type(obj)}")


def _decode(blob: bytes, pos: int):
    tag = blob[pos]
    pos += 1
    if tag == _TAG_INT:
        v = int.from_bytes(blob[pos : pos + 8], "little")
        if v >= 1 << 63:  # two's complement sign
            v -= 1 << 64
        return v, pos + 8
    if tag == _TAG_BYTES:
        n = int.from_bytes(blob[pos : pos + 4], "little")
        return blob[pos + 4 : pos + 4 + n], pos + 4 + n
    if tag == _TAG_LIST:
        n = int.from_bytes(blob[pos : pos + 4], "little")
        pos += 4
        items = []
        for _ in range(n):
            v, pos = _decode(blob, pos)
            items.append(v)
        return items, pos
    if tag == _TAG_NONE:
        return None, pos
    raise ValueError("bad tag in encoded blob")


def decode(blob: bytes):
    obj, pos = _decode(blob, 0)
    if pos != len(blob):
        raise ValueError("trailing bytes in encoded blob")
    return obj
