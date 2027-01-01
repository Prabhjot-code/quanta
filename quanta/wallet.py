"""Wallets: keys, note scanning, and transaction construction.

Each wallet owns
  * an XMSS account key (hash-based PQ signature) for the transparent layer,
  * a window of toy-LWE receiving keys (rotating "stealth" addresses),
  * its decrypted note set — the private view of the shielded pool.

Wallets scan every applied transaction Monero-style: each output payload is
decrypted with every window key; success means the note belongs to us.
"""
from __future__ import annotations

import os
import random

from .hashing import shake, encode, decode
from .lattice import commit, KDIM, MAX_VALUE
from .kem import KemKey
from .notes import (
    nullifier, nullifier_tag, try_decrypt_payload, create_note_secret,
    encrypt_payload,
)
from . import sig as xsig
from . import tx as TX
from .vm import script_hash

WINDOW = 8
RING_SIZE = 6


DECOY_SHAPE = 0.8     # < 1 → young-heavy with a tail (see docstring)
DECOY_SCALE = 12.0    # in windows


def decoy_weight(age: int) -> float:
    """Gamma-family spend-age weight for a decoy candidate (windows).

    Real spends skew toward recent outputs, so uniform sampling over an
    age-skewed pool marks the real input as statistically anomalous —
    Monero's documented lesson.  v0.9 replaced the 1/(1+age) heuristic
    with a discretized gamma-like family  w(a) = (a+1)^(shape−1)·e^(−a/scale)
    — the parameterized family Monero fits to its observed spend-age
    histogram (their gamma params: shape≈19.2 over seconds ≈ young-heavy
    with long tail).  Honest caveat: the shape/scale here are PLAUSIBLE,
    not fitted — no real chain data exists to fit in a demo; fitting to
    observed spend ages is a production task.  Falls back to uniform
    if the whole candidate set is past the tail (all-zero weights)."""
    import math
    a = max(0, int(age))
    return (a + 1.0) ** (DECOY_SHAPE - 1.0) * math.exp(-a / DECOY_SCALE)


class Wallet:
    def __init__(self, name: str, seed: bytes | None = None):
        self.name = name
        seed = seed or os.urandom(32)
        self.master = seed
        self.sig = xsig.SigKeyPair(shake(b"WALLET-SIG", seed, outlen=32))
        self.kem_seed = shake(b"WALLET-KEM", seed, outlen=32)
        self.kem_sks = [KemKey.from_seed(self.kem_seed, j) for j in range(WINDOW)]
        self.notes = {}          # encode(cm) -> note secret
        self._slot = 0

    # ------------------------------------------------------------ addresses

    def address(self) -> list:
        """Receiving address = window of toy-LWE public keys."""
        return [k.pk for k in self.kem_sks]

    def _next_slot_pk(self, addr):
        """Senders rotate through the recipient's published window."""
        pk = addr[self._slot % len(addr)]
        self._slot += 1
        return pk

    # ------------------------------------------------------------ scanning

    def scan(self, tx) -> None:
        for out in tx["outputs"]:
            note = try_decrypt_payload(self.kem_sks, out["payload"])
            if note is None:
                continue
            cm = commit(note["v"], note["r"])
            if list(cm) != list(out["cm"]):
                continue  # corrupted/garbage decrypt — not ours
            tag = nullifier_tag(note["nf_seed"])
            if list(tag) != list(out.get("tag", [])):
                continue  # tag mismatch — not ours / corrupt
            self.notes[encode(out["cm"])] = note

    def balance(self) -> int:
        return sum(n["v"] for n in self.notes.values())

    def pick_note(self, min_v: int, script_free: bool = True):
        for key, note in self.notes.items():
            if script_free and note["script_hash"] is not None:
                continue
            if note["v"] >= min_v:
                return key, note
        raise ValueError(
            f"[{self.name}] no unspent note >= {min_v} (balance={self.balance()})"
        )

    # ------------------------------------------------------------ outputs

    def _make_output(self, value: int, kem_pk, script_hash=None):
        secret = create_note_secret(value, script_hash)
        cm = commit(value, secret["r"])
        tag = nullifier_tag(secret["nf_seed"])
        cts = encrypt_payload(kem_pk, value, secret["r"],
                              secret["nf_seed"], script_hash)
        out = {
            "cm": list(cm),
            "script_hash": script_hash,
            "tag": list(tag),
            "range": None,          # filled by prove_output_ranges
            "payload": cts,
        }
        return out, secret

    # ------------------------------------------------------------ mint

    def mint(self, ledger, recipients, scripts=None) -> dict:
        """Recipients: list of (address, value); scripts: script|None each."""
        scripts = scripts or [None] * len(recipients)
        outs, secrets = [], []
        total = 0
        for (addr, value), script in zip(recipients, scripts):
            sh_ = script_hash(script) if script is not None else None
            pk = self._next_slot_pk(addr)
            out, secret = self._make_output(value, pk, sh_)
            outs.append(out)
            secrets.append(secret)
            total += value
        tx = {
            "type": "MINT",
            "account": self.sig.pub,
            "total": total,
            "outputs": outs,
            "total_proof": None,
            "sig": None,
        }
        sh = TX.sighash(tx)
        tx["sig"] = xsig.sig_to_blob(self.sig.sign(sh))
        TX.prove_output_ranges(tx, secrets)
        TX.prove_mint_total(tx, [sec["r"] for sec in secrets])
        ledger.submit(tx)
        return tx

    # ------------------------------------------------------------ shielded

    def send_private(self, ledger, to_address, value: int, fee: int = 2) -> dict:
        if not (0 < value <= MAX_VALUE):
            raise ValueError("value out of demo range")
        key, note = self.pick_note(value + fee)
        change = note["v"] - value - fee
        outs, secrets = [], []
        out, secret = self._make_output(value, self._next_slot_pk(to_address))
        outs.append(out); secrets.append(secret)
        if change > 0:
            cout, csecret = self._make_output(
                change, self._next_slot_pk(self.address()))
            outs.append(cout); secrets.append(csecret)
        ring = self._build_ring(
            ledger, commit(note["v"], note["r"]),
            nullifier_tag(note["nf_seed"]))
        tx = {
            "type": "SPEND",
            "ring": ring,
            "nullifier": list(nullifier(note["nf_seed"])),
            "fee": fee,
            "outputs": outs,
            "spend_proof": None,
        }
        TX.prove_output_ranges(tx, secrets)
        TX.prove_spend(tx, note["r"], note["k"], note["w"],
                       [s["r"] for s in secrets])
        ledger.submit(tx)
        self.notes.pop(key, None)
        return tx

    def _build_ring(self, ledger, real_cm, real_tag):
        ring = [[list(real_cm), list(real_tag)]]
        candidates = [
            enc for enc, meta in ledger.pool.items()
            if meta["script_hash"] is None and enc != encode(real_cm)
        ]
        if not candidates:
            return ring
        n_decoys = min(max(1, RING_SIZE - 1), len(candidates))
        # AGE-WEIGHTED decoy sampling: real spend-time distributions skew
        # toward recent outputs (Monero's hard-won lesson — uniform sampling
        # over an age-skewed pool leaks the real spend as "the odd one").
        # Weights favor younger notes; a fitted gamma would be production.
        now = getattr(ledger, "window_idx", None)
        if now is None:
            now = getattr(ledger, "height", 0)
        weights = [decoy_weight(now - meta.get("created", now))
                   for enc, meta in
                   ((e, ledger.pool[e]) for e in candidates)]
        if sum(weights) <= 0.0:
            weights = None      # all past the tail → uniform fallback
        for enc in random.choices(candidates, weights=weights, k=n_decoys):
            meta = ledger.pool[enc]
            ring.append([list(decode(enc)), list(meta["tag"])])
        return ring

    # --------------------------------------------------------- script spends

    def sign_message(self, msg: bytes) -> bytes:
        """XMSS signature blob over an external message (e.g. a sighash)."""
        return xsig.sig_to_blob(self.sig.sign(msg))

    def redeem_script_note(self, ledger, note_key, script: bytes, args,
                           output_value: int, fee: int = 0,
                           recipient_addr=None) -> dict:
        """Spend a script-locked note (hashlock / timelock / multisig...).

        Balance rule: input value = output_value + fee.
        """
        note = self.notes[note_key]
        in_value = note["v"]
        if output_value + fee != in_value:
            raise ValueError(
                f"[{self.name}] outputs+fee ({output_value}+{fee}) must equal "
                f"locked value {in_value}"
            )
        addr = recipient_addr or self.address()
        out, secret = self._make_output(output_value, self._next_slot_pk(addr))
        tx = {
            "type": "SCRIPT_SPEND",
            "input_cm": list(commit(note["v"], note["r"])),
            "input_tag": list(nullifier_tag(note["nf_seed"])),
            "script": script,
            "args": args,
            "nullifier": list(nullifier(note["nf_seed"])),
            "fee": fee,
            "outputs": [out],
            "spend_proof": None,
        }
        TX.prove_output_ranges(tx, [secret])
        TX.prove_script_spend(tx, note["r"], note["k"], note["w"],
                              [secret["r"]])
        ledger.submit(tx)
        self.notes.pop(note_key, None)
        return tx

    def build_script_spend_shell(self, note_key, script: bytes,
                                 output_value: int, fee: int = 0,
                                 recipient_addr=None):
        """For multi-party (multisig) redemption: shell is sighash-final
        before `args` and proofs are filled in, so co-signers can sign."""
        note = self.notes[note_key]
        if output_value + fee != note["v"]:
            raise ValueError("outputs+fee must equal locked value")
        addr = recipient_addr or self.address()
        out, secret = self._make_output(output_value, self._next_slot_pk(addr))
        tx = {
            "type": "SCRIPT_SPEND",
            "input_cm": list(commit(note["v"], note["r"])),
            "input_tag": list(nullifier_tag(note["nf_seed"])),
            "script": script,
            "args": [],               # witness — excluded from sighash
            "nullifier": list(nullifier(note["nf_seed"])),
            "fee": fee,
            "outputs": [out],
            "spend_proof": None,
        }
        return tx, note, secret

    # ------------------------------------------------------------- exits

    def build_exit_proofs(self, note: dict, aux: bytes):
        """Ownership proofs for an exit intent: range proof + nullifier
        binding (nf = B·k with (k, w) opening the note's tag)."""
        cm = commit(note["v"], note["r"])
        from .lattice import prove_range
        range_proof = prove_range(note["v"], note["r"], aux)
        nf = nullifier(note["nf_seed"])
        tag = nullifier_tag(note["nf_seed"])
        nf_proof = TX.prove_exit_binding(tag, nf, note["k"], note["w"],
                                          shake(b"EXIT-NF", aux))
        return cm, range_proof, nf_proof

    def file_exit(self, settle, agg, note_key):
        """File an exit intent on L1 for one of our notes (full flow:
        membership witness + range proof + nullifier-binding proof)."""
        from .settlement import exit_aux
        note = self.notes[note_key]
        cm = commit(note["v"], note["r"])
        idx, path = agg.witness(cm)
        aux = exit_aux(encode(cm), settle.window_idx)
        _, range_proof, nf_proof = self.build_exit_proofs(note, aux)
        settle.exit_note(note, path, idx, range_proof, cm, nf_proof)
        return note
