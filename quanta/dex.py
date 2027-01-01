"""DEX leg for Quanta (v0.10): a two-asset confidential swap pool.

Assets: QUA (asset-1) and ALPH (asset-2 — the demo's second native-style
asset; nothing claims to BE Alephium).  The pool is ONE two-asset note
C_pool = A·r + v1·G + v2·G2 holding both reserves, amounts hidden.

A swap is single-user AMM style: the user spends their single-asset note
plus the pool's rolling note (2 named inputs), and receives a fill note,
a change note, and the updated rolling pool note.  ONE conservation
OR-proof shows the two-asset flows balance (value terms cancel —
lattice.commit2), per-input nullifier binding closes re-spend inflation
(v0.4 construction, per-input since SWAP inputs are NAMED — no ring to
mix), and per-output two-asset range proofs bound both amounts.

Pricing (explicit, deliberately simple): constant-reserve product in the
CLEAR for the pool operator's own bookkeeping (r1·r2 = k with a 0.3%
fee), computed on PRIVATE reserves — the chain never sees the reserves;
the arithmetic here is the wallet-side quote.  An on-chain-enforced
confidential constant-function invariant (C ≤ product bound as a
committed relation) is the natural next statement — noted in DESIGN.md
§26 as future work, honestly not done here.

Payloads: two-asset note secrets use the QNT2 format (v1, v2, r, nf_seed)
sealed with the same FO-structured KEM.
"""
from __future__ import annotations

import os

from .hashing import encode
from .lattice import D, BETA, commit2, small
from .notes import nf_secrets, nullifier, nullifier_tag
from .kem import seal, open as kem_open

MAGIC2 = b"QNT2"
FEE_BPS = 30          # 0.30% swap fee (pool-side parameter)


# ---------------------------------------------------------------------------
# Two-asset note secrets + payload
# ---------------------------------------------------------------------------

def _pack_r(r) -> bytes:
    return bytes(x + BETA for x in r)


def _unpack_r(b: bytes):
    return [x - BETA for x in b]


def payload2_bytes(v1: int, v2: int, r, nf_seed: bytes) -> bytes:
    parts = [MAGIC2, v1.to_bytes(2, "little"), v2.to_bytes(2, "little"),
             _pack_r(r), nf_seed]
    return b"".join(parts)


def seal2(kem_pk, v1, v2, r, nf_seed):
    return seal(kem_pk, payload2_bytes(v1, v2, r, nf_seed))


def try_decrypt2(window_sks, blob):
    """Return {v1, v2, r, nf_seed, k, w} or None; wrong keys hit the
    KEM's implicit rejection (indistinguishable)."""
    for kem in window_sks:
        plain = kem_open(kem, blob)
        if plain is None:
            continue
        if len(plain) < 4 + 2 + 2 + D + 32 or not plain.startswith(MAGIC2):
            continue
        pos = 4
        v1 = int.from_bytes(plain[pos:pos + 2], "little")
        pos += 2
        v2 = int.from_bytes(plain[pos:pos + 2], "little")
        pos += 2
        r = _unpack_r(plain[pos:pos + D])
        pos += D
        nf_seed = plain[pos:pos + 32]
        k, w = nf_secrets(nf_seed)
        return {"v1": v1, "v2": v2, "r": r, "nf_seed": nf_seed,
                "k": k, "w": w}
    return None


def create2(v1: int, v2: int):
    r = small(D)
    nf_seed = os.urandom(32)
    k, w = nf_secrets(nf_seed)
    return {"v1": v1, "v2": v2, "r": r, "nf_seed": nf_seed,
            "k": k, "w": w}


def tag_of(note) -> list:
    return list(nullifier_tag(note["nf_seed"]))


def cm_of(note) -> list:
    return list(commit2(note["v1"], note["v2"], note["r"]))


# ---------------------------------------------------------------------------
# Two-asset wallet (scans SWAP outputs)
# ---------------------------------------------------------------------------

class DexWallet:
    def __init__(self, name: str, seed: bytes):
        from .wallet import Wallet, WINDOW
        self.name = name
        self.base = Wallet(name, seed=seed)
        self.kem_sks = self.base.kem_sks
        self.notes = {}               # encode(cm) -> two-asset note secret

    def address(self):
        return self.base.address()

    def kem_pks(self):
        return [k.pk for k in self.kem_sks]

    def scan_swap(self, tx) -> None:
        for out in tx["outputs"]:
            note = try_decrypt2(self.kem_sks, out["payload"])
            if note is None:
                continue
            cm = commit2(note["v1"], note["v2"], note["r"])
            if list(cm) != list(out["cm"]):
                continue
            self.notes[encode(out["cm"])] = note

    def balance(self, asset: int) -> int:
        key = "v1" if asset == 1 else "v2"
        return sum(n[key] for n in self.notes.values())

    def mint2(self, ledger, recipients, total1=None, total2=None):
        """Account-signed two-asset mint (chain.py MINT2).  recipients:
        list of (address, v1, v2).  Asset-1 total debited from the
        account's transparent QUA balance; asset-2 is devnet-faucet
        semantics (documented)."""
        from .notes import nullifier_tag
        outs, secrets = [], []
        t1 = total1 if total1 is not None else sum(r[1] for r in recipients)
        t2 = total2 if total2 is not None else sum(r[2] for r in recipients)
        for (addr, v1, v2) in recipients:
            s = create2(v1, v2)
            cm = commit2(v1, v2, s["r"])
            tag = nullifier_tag(s["nf_seed"])
            outs.append({"cm": list(cm), "tag": list(tag),
                         "range2": None,
                         "payload": seal2(addr[0], v1, v2, s["r"],
                                          s["nf_seed"])})
            secrets.append(s)
        from . import sig as xsig
        from . import tx as TX
        tx = {"type": "MINT2", "account": self.base.sig.pub,
              "total1": t1, "total2": t2, "outputs": outs,
              "total_proof": None, "sig": None}
        sh = TX.sighash(tx)
        tx["sig"] = xsig.sig_to_blob(self.base.sig.sign(sh))
        TX.prove_mint2(tx, secrets)
        ledger.submit(tx)
        self.scan_swap(tx)
        return tx


# ---------------------------------------------------------------------------
# The pool
# ---------------------------------------------------------------------------

class SwapPool:
    """A confidential two-asset pool.  Reserves are private (one note);
    the operator quotes prices from the private book (constant product
    with fee), the chain verifies only conservation + ranges."""

    def __init__(self, name: str, seed: bytes):
        self.wallet = DexWallet(name, seed)
        self.note = None               # the rolling pool note — set by seed()
        self._slot = 0

    def seed(self, ledger, funder, r1: int, r2: int):
        """Fund the pool ON-CHAIN: its single rolling note is minted by a
        MINT2 to the pool wallet.  A note created off-chain could never be
        spent — the ledger would reject it ("not in note pool") — so the
        pool's entire book is chain-visible commitments from birth."""
        tx = funder.mint2(ledger, [(self.wallet.address(), r1, r2)])
        self.wallet.scan_swap(tx)
        if len(self.wallet.notes) != 1:
            raise ValueError("pool seed: expected exactly one pool note")
        self.note = next(iter(self.wallet.notes.values()))
        return self.note

    def _pk(self, addr):
        pk = addr[self._slot % len(addr)]
        self._slot += 1
        return pk

    def quote(self, amount: int, asset_in: int = 1) -> int:
        """Constant-product output quote with fee, for either direction
        (operator-side, on private reserves — the chain checks
        conservation, not the price; a malicious operator quoting badly is
        a fairness issue, not a solvency one: conservation holds
        regardless)."""
        r1, r2 = self.note["v1"], self.note["v2"]
        if asset_in == 1:
            if r1 + amount <= 0:
                return 0
            out = int(r2 * amount / (r1 + amount))
        else:
            if r2 + amount <= 0:
                return 0
            out = int(r1 * amount / (r2 + amount))
        return int(out * (10_000 - FEE_BPS) / 10_000)

    def build_swap(self, ledger, user, amount: int, asset_in: int = 1,
                   fee: int = 0, submit: bool = True) -> dict:
        """Single-user AMM swap against the pool (the pool is the
        counterparty): user pays `amount` of `asset_in`, receives the
        constant-product quote of the other asset — all four amounts
        hidden.  Conservation covers the user's note + the pool note.
        `submit=False` builds and proves without submitting (tests use
        it to tamper with a FRESH tx, so the rejection comes from the
        proof that's under test, not from nullifier freshness)."""
        out = self.quote(amount, asset_in)
        if out <= 0:
            raise ValueError("quote too small")
        user_note = user.notes.pop(_single_key(user, asset_in, amount))
        pool_old = self.note
        # the pool wallet drops its spent note too (Monero-style: spent
        # secrets never count toward balance), so balances stay honest
        self.wallet.notes.pop(encode(cm_of(pool_old)))
        if asset_in == 1:
            fill = (0, out)                    # user receives asset-2
            pool_new = create2(pool_old["v1"] + amount,
                              pool_old["v2"] - out)
        else:
            fill = (out, 0)                    # user receives asset-1
            pool_new = create2(pool_old["v1"] - out,
                              pool_old["v2"] + amount)
        change_v1 = user_note["v1"] - (amount if asset_in == 1 else 0)
        change_v2 = user_note["v2"] - (amount if asset_in == 2 else 0)
        outs, out_secrets = [], []
        for v1, v2 in ((fill[0], fill[1]), (change_v1, change_v2)):
            if v1 == 0 and v2 == 0:              # zero-value change: skip
                continue
            s = create2(v1, v2)
            outs.append(_out(user, s))
            out_secrets.append(s)
        # the pool output IS the rolling note — its secret is pool_new
        # itself, so swap N+1 spends exactly what swap N created
        outs.append(_out(self.wallet, pool_new))
        out_secrets.append(pool_new)
        self.note = pool_new
        tx = {
            "type": "SWAP",
            "in1": cm_of(user_note), "in1_tag": tag_of(user_note),
            "pool_in": cm_of(pool_old), "pool_tag": tag_of(pool_old),
            "nfs": [list(nullifier(user_note["nf_seed"])),
                    list(nullifier(pool_old["nf_seed"]))],
            "fee": fee,
            "outputs": outs,
            "conservation_proof": None, "binding_proofs": None,
        }
        from . import tx as TX
        TX.prove_swap(tx, user_note, pool_old, out_secrets)
        if submit:
            ledger.submit(tx)
            for w in (user, self.wallet):
                w.scan_swap(tx)
        return tx


def _out(wallet, secret) -> dict:
    """One two-asset output for `wallet`, carrying `secret` (v1, v2, r,
    nf_seed): commitment + nullifier-tag + KEM payload; range2 filled by
    the prover."""
    cm = commit2(secret["v1"], secret["v2"], secret["r"])
    tag = nullifier_tag(secret["nf_seed"])
    return {"cm": list(cm), "tag": list(tag), "range2": None,
            "payload": seal2(wallet.address()[0], secret["v1"],
                             secret["v2"], secret["r"], secret["nf_seed"])}


def _single_key(wallet, asset, min_v):
    """Find a note with exactly min_v on `asset` and zero on the other
    (pool outputs are single-asset notes), falling back to any note with
    enough on `asset` (the pool's own note)."""
    key, other = ("v1", "v2") if asset == 1 else ("v2", "v1")
    for k, n in wallet.notes.items():
        if n[other] == 0 and n[key] == min_v:
            return k
    for k, n in wallet.notes.items():
        if n[key] >= min_v:
            return k
    raise ValueError(f"[{wallet.name}] no note with {min_v} of asset-{asset}")
