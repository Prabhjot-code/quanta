"""Erasure coding for data availability (v0.9): Reed–Solomon over GF(2^61−1).

The aggregation tier's window data (txs, proofs, payloads) must survive
even if some DA storage/relays disappear: encode a blob into n shares,
ANY k of which reconstruct it exactly.  This is the simulation of a real
DA market (4844-style blobs + sampling) — honest scope: erasure ONLY
(not Byzantine errors; wrong/corrupt shares are DETECTED via the root
check after reconstruction, not corrected).

Construction (systematic RS, pure stdlib):
  * data → 7-byte symbols (each < q, safe field elements)
  * symbols padded to R rows × k columns; each row is a degree-(k−1)
    polynomial p(x) over GF(q) evaluated at x = 1..n
  * share j = 24-byte header ‖ p(j) for every row — any k shares
    interpolate each row back exactly (Lagrange; inverses via pow(x,q−2,q))
  * root = H(data) — verifiable by anyone AFTER reconstructing from any
    k shares (a Merkle root over shares with per-share inclusion proofs
    is the production upgrade; here the root commits to the data itself)

Field size note: q = 2^61−1 holds 7-byte symbols with room; 8-byte
symbols could overflow the field.
"""
from __future__ import annotations

from .hashing import shake

Q = (1 << 61) - 1
SYM = 7                      # symbol size in bytes (< q)
HDR = 24                      # fixed header: length(8) rows(4) k(4) n(4) j(4)


def _inv(a: int) -> int:
    return pow(a % Q, Q - 2, Q)


def _lagrange_eval(points, x: int) -> int:
    """Value at `x` of the degree-(k−1) polynomial through `points`."""
    total = 0
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            num = num * (x - xj) % Q
            den = den * (xi - xj) % Q
        total = (total + yi * num % Q * _inv(den)) % Q
    return total


def _symbols(data: bytes, count: int):
    if count <= 0:
        return []
    padded = data.ljust(SYM * count, b"\x00")
    return [int.from_bytes(padded[i * SYM:(i + 1) * SYM], "little")
            for i in range(count)]


def encode(data: bytes, k: int, n: int) -> tuple[list[bytes], bytes]:
    """(shares, root): n shares, any k reconstruct exactly."""
    if k < 1 or n < k:
        raise ValueError("need 1 <= k <= n")
    total_syms = (len(data) + SYM - 1) // SYM
    rows = (total_syms + k - 1) // k
    syms = _symbols(data, rows * k)
    xs = list(range(1, n + 1))
    row_points = [xs[i] for i in range(k)]
    shares = []
    for xj in xs:
        body = b"".join(
            _lagrange_eval(
                [(row_points[i], syms[r * k + i]) for i in range(k)], xj
            ).to_bytes(8, "little")
            for r in range(rows))
        header = len(data).to_bytes(8, "little") \
            + rows.to_bytes(4, "little") + k.to_bytes(4, "little") \
            + n.to_bytes(4, "little") + xj.to_bytes(4, "little")
        shares.append(header + body)
    root = shake(b"DA-DATA", data, outlen=32)
    return shares, root


def reconstruct(shares, root: bytes | None = None) -> bytes | None:
    """Rebuild the blob from >= k distinct shares; None if not enough
    shares, malformed, or (root given) the reconstruction mismatches."""
    try:
        seen = {}                     # x_j -> (rows, k, body)
        for sh in shares:
            if not isinstance(sh, (bytes, bytearray)) or len(sh) < HDR:
                return None
            sh = bytes(sh)
            length = int.from_bytes(sh[0:8], "little")
            rows = int.from_bytes(sh[8:12], "little")
            k = int.from_bytes(sh[12:16], "little")
            j = int.from_bytes(sh[20:24], "little")
            if rows < 0 or k < 1 or not (1 <= j):
                return None
            body = sh[HDR:]
            if len(body) != rows * 8:
                return None
            seen[j] = (rows, k, body)
        if not seen:
            return None
        rows, k, _ = next(iter(seen.values()))
        if len(seen) < k:
            return None               # not enough shares — erasure remains
        xs = sorted(seen.keys())[:k]
        out_syms = [0] * (rows * k)
        for r in range(rows):
            points = [(x, int.from_bytes(
                seen[x][2][r * 8:(r + 1) * 8], "little")) for x in xs]
            for i in range(k):
                out_syms[r * k + i] = _lagrange_eval(points, i + 1)
        blob = b"".join(s.to_bytes(SYM, "little") for s in out_syms)
        if length > len(blob):
            return None
        result = blob[:length]
        if root is not None and shake(b"DA-DATA", result, outlen=32) != root:
            return None               # corrupt/tampered share detected
        return result
    except Exception:
        return None


def data_root(data: bytes) -> bytes:
    """The commitment users check against after reconstruction."""
    return shake(b"DA-DATA", data, outlen=32)
