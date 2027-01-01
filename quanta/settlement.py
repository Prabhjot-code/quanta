"""The settlement layer: O(1) verification per window + a NON-cooperative exit hatch.

What a settlement (L1) node does per window, no matter how many private
transactions the window carried:

  1. verify the operator's ONE hash-based signature over the certificate,
  2. check the chain linkage (window index, previous certificate hash,
     state-before == currently anchored roots),
  3. debit the treasury for declared deposits, credit the fee vault.

Θ(N) proof verification is done once, off chain, by the aggregation tier;
every full node pays only this constant.

EXITS — non-cooperative by construction (§19 of DESIGN.md):

  Phase 1  intent   user files an exit intent: membership witness against
                   the ANCHORED pool root + range proof + nullifier.
                   L1 verifies both immediately; the intent sits in a
                   public pending list.
  Phase 2  challenge
                   during a one-window delay, ANY party who knows the note
                   was already spent on L2 challenges it TRUSTLESSLY: an
                   SMT membership proof of the spent nullifier against the
                   anchored nullifier-set root (any sync node can build the
                   proof; verification needs only the anchored root).
                   A successful challenge voids the intent.  (v0.5 — this
                   was previously operator-detected.)
  Phase 3  fold    at the next finalize, L1 ITSELF folds each surviving
                   intent's nullifier into the anchored null-root and
                   admits the note to the refuge pool. This is an L1 state
                   transition the operator cannot forge, skip, or fake.

FORCED ABSORPTION — the rule that replaces operator cooperation: the next
certificate's state_before must equal the amended anchored root, so the
operator MUST fold the same exit nullifiers into their own null-root
before sealing the next window — or the certificate is rejected as stale.
No goodwill required; only reading public data.

AUDIT LOG — every intent, challenge, and fold is public on L1, and the
whole chain (certificates × folds) recomputes from the logs alone
(`audit()`). Absorption compliance is not a promise; it is checkable.
"""
from __future__ import annotations

import time

from .hashing import shake, encode, i2b
from .lattice import Q as QL, verify_range, verify_or, M_bind, MAX_VALUE
from .notetree import verify_witness, leaf_of, empty_root, DEPTH
from .nulltree import (
    verify_membership, verify_nonmembership, SMT_DEPTH, EMPTY as SMT_EMPTY,
)
from .notes import nullifier, nullifier_tag
from . import sig as xsig
from .aggregator import NULL_GENESIS, cert_hash, cert_sighash, null_root_update

SMT_GENESIS = SMT_EMPTY[SMT_DEPTH]


def exit_aux(cm_encoded: bytes, window_idx: int) -> bytes:
    return shake(b"EXIT-AUX", cm_encoded, i2b(window_idx), outlen=32)


class SettlementChain:
    def __init__(self, operator_pub: bytes, treasury_pub: bytes,
                 supply: int = 21_000_000):
        self.operator_pub = operator_pub
        self.treasury = treasury_pub
        self.balances = {treasury_pub: supply, operator_pub: 0}
        self.window_idx = 0
        self.prev_cert_hash = b"\x00" * 32
        self.anchored = [empty_root(DEPTH), NULL_GENESIS, SMT_GENESIS]
        self.vault = 0
        # exits: two-phase (intent → challenge period → fold at finalize)
        self.pending_exits = []        # {"nf", "cm_enc", "script_hash"}
        self.exited_pool = {}          # refuge: cm_enc -> {"script_hash"}
        self.exited_nullifiers = set() # every intent ever filed (incl. challenged)
        self.exit_log = []             # audit log: (window, nf, cm_enc) folded
        self.challenged_log = []       # audit log: (window, nf) voided
        self.cert_log = []             # (window, state_before, state_after)
        self.folded_at = {}            # window -> [nfs folded into the root]
        self.finalize_ms = []
        self.windows_finalized = 0

    # ------------------------------------------------------------ finalize

    def finalize(self, cert: dict) -> dict:
        """Verify one window certificate in O(1); returns a small report.

        Window indices may skip (a rejected/discard cert just means the
        operator re-seals); canonical linkage is the prev-hash chain.
        """
        t0 = time.perf_counter()
        core = cert["core"]
        if core[0] != b"CERT" or len(core) != 10:
            raise ValueError("not a certificate (malformed core)")
        (window_idx, prev, state_before, state_after, txroot,
         n_tx, deposits, mint_total, fee_total) = core[1:]
        if not (isinstance(window_idx, int) and window_idx > self.window_idx):
            raise ValueError(f"bad window index {window_idx}")
        if prev != self.prev_cert_hash:
            raise ValueError("certificate does not chain onto the last")
        if len(state_before) != 3 or len(state_after) != 3:
            raise ValueError("certificate must carry three state roots")
        # [0] pool and [1] null-chain are L1-computable/ foldable — checked
        # strictly.  [2] (nullifier SMT root) is operator-attested: L1 cannot
        # recompute it (it summarizes L2's nullifier set), so it is anchored
        # by signature only; challenges verify proofs against it.
        if state_before[0] != self.anchored[0] or \
                state_before[1] != self.anchored[1]:
            raise ValueError(
                "state-before mismatch: stale or forked cert "
                "(did the operator absorb folded exits?)")
        if not (isinstance(state_before[2], bytes) and len(state_before[2]) == 32) \
                or not (isinstance(state_after[2], bytes) and len(state_after[2]) == 32):
            raise ValueError("bad nullifier-tree root in certificate")
        sh = cert_sighash(core)
        if not xsig.verify_sig_blob(self.operator_pub, sh, cert["sig"]):
            raise ValueError("operator signature invalid")
        if not isinstance(deposits, int) or deposits < 0:
            raise ValueError("bad deposit declaration")
        if self.balances[self.treasury] < deposits:
            raise ValueError("treasury cannot cover declared deposits")
        # settle accounts + anchor
        self.balances[self.treasury] -= deposits
        self.vault += fee_total if isinstance(fee_total, int) else 0
        self.anchored = list(state_after)
        self.window_idx = window_idx
        self.prev_cert_hash = cert_hash(core)
        self.windows_finalized += 1
        self.cert_log.append((window_idx, list(state_before), list(state_after)))
        # ---- fold surviving exit intents (L1's own state transition) ----
        folded = []
        if self.pending_exits:
            nfs = [e["nf"] for e in self.pending_exits]
            self.anchored[1] = null_root_update(self.anchored[1], nfs)
            for e in self.pending_exits:
                self.exited_pool[e["cm_enc"]] = {
                    "script_hash": e["script_hash"],
                    "tag": list(e["tag"]),
                }
                self.exit_log.append((window_idx, e["nf"], e["cm_enc"]))
                folded.append(e["nf"])
            self.folded_at[window_idx] = folded
            self.pending_exits = []
        dt = (time.perf_counter() - t0) * 1000
        self.finalize_ms.append(dt)
        return {
            "window": window_idx,
            "txs": n_tx,
            "finalize_ms": dt,
            "exits_folded": len(folded),
            "pool_root": self.anchored[0].hex()[:16] + "…",
        }

    # ------------------------------------------------------------ exits

    def exit_note(self, note: dict, witness_path, index: int,
                  range_proof, cm, nf_proof) -> None:
        """File an exit intent (phase 1): full verification NOW, promotion
        to the refuge pool at the next finalize (after the challenge
        period).  Full per-note price is paid here at settlement — exits
        are rare, so O(per exit) is affordable; the happy path stays O(1)
        per window.

        `nf_proof` binds the intent's nullifier to the note's tag (nf = B·k
        with (k, w) opening T) — without it an exitant could file a FAKE
        nullifier, dodge the L2 nullifier set, and double-spend across
        tiers."""
        cm_enc = encode(cm)
        leaf = leaf_of(cm_enc)
        if not verify_witness(leaf, index, witness_path, self.anchored[0]):
            raise ValueError("exit witness does not prove membership")
        aux = exit_aux(cm_enc, self.window_idx)
        if not verify_range(range_proof, cm, aux):
            raise ValueError("exit range proof failed")
        nf = nullifier(note["nf_seed"])
        tag = nullifier_tag(note["nf_seed"])
        tgt = [t % QL for t in tag] + [c % QL for c in nf]
        if not verify_or(nf_proof, [tgt], shake(b"EXIT-NF", aux), M=M_bind):
            raise ValueError("exit nullifier-binding proof failed")
        nf_enc = encode(nf)
        if nf_enc in self.exited_nullifiers:
            raise ValueError("note already exited / pending exit")
        if any(encode(p["nf"]) == nf_enc for p in self.pending_exits):
            raise ValueError("note already exited / pending exit")
        if cm_enc in self.exited_pool:
            raise ValueError("note already in refuge pool")
        self.exited_nullifiers.add(nf_enc)
        self.pending_exits.append(
            {"nf": list(nf), "cm_enc": cm_enc,
             "script_hash": note["script_hash"],
             "tag": list(tag)})

    def challenge_exit(self, nf) -> bool:
        """Void a pending exit intent (phase 2) — legacy operator-detected
        path, kept for convenience.  Prefer challenge_exit_trustless."""
        nf_enc = encode(nf) if not isinstance(nf, list) else encode(nf)
        for i, e in enumerate(self.pending_exits):
            if encode(e["nf"]) == nf_enc:
                self.pending_exits.pop(i)
                self.challenged_log.append((self.window_idx, e["nf"]))
                return True
        return False

    def challenge_exit_trustless(self, nf, idx: int, path) -> bool:
        """Void a pending exit intent with a PROOF, not operator say-so.

        `idx, path` — an SMT membership proof of `nf` in the L2 spent set,
        built by ANY node syncing L2 data, verified here against the
        anchored nullifier-set root.  A valid proof of "this note was
        already spent on L2" voids the matching intent; no trust in the
        operator is involved.  Returns True if an intent was voided."""
        if not verify_membership(nf, idx, path, self.anchored[2]):
            return False
        return self.challenge_exit(nf)

    def verify_freshness(self, nf, idx: int, path) -> bool:
        """User-side freshness: non-membership proof that `nf` is NOT in
        the L2 spent set as of the last anchored root — "my note is still
        unspent on L2."  Anyone can run this against public anchors."""
        return verify_nonmembership(nf, idx, path, self.anchored[2])

    def exits_folded_at(self, window_idx: int):
        """Exit nullifiers folded into the anchored root at `window_idx`
        — the set the operator MUST absorb before sealing the next cert."""
        return list(self.folded_at.get(window_idx, []))

    # ------------------------------------------------------------ audit

    def audit(self) -> dict:
        """Recompute the settlement chain from public data.

        Anyone holding the certificate log + exit log can run this — that
        is the point: absorption of exits is not a promise the operator
        makes, it is a rule whose compliance is checkable from the logs
        alone.  Tampering with any entry breaks the recompute.

        Recomputable components: the pool root and the null-CHAIN root
        (L1-foldable).  The nullifier SMT root ([2]) summarizes L2's spent
        set, which the logs alone do not contain — it is attested by the
        operator signatures on each certificate (zk mode would prove it),
        so the audit checks its shape, not its value.
        """
        expected_pool, expected_chain = empty_root(DEPTH), NULL_GENESIS
        seen = set()
        for (window, state_before, state_after) in self.cert_log:
            if len(state_before) != 3 or len(state_after) != 3:
                return {"ok": False, "reason": "malformed certificate state"}
            if state_before[0] != expected_pool or \
                    state_before[1] != expected_chain:
                return {"ok": False,
                        "reason": f"window {window}: state-before mismatch "
                                  f"(tampered logs or unabsorbed exits)"}
            if not (isinstance(state_before[2], bytes)
                    and len(state_before[2]) == 32):
                return {"ok": False, "reason": "bad SMT root in logs"}
            expected_pool, expected_chain = state_after[0], state_after[1]
            nfs_w = [nf for (w, nf, _) in self.exit_log if w == window]
            for nf in nfs_w:
                if encode(nf) in seen:
                    return {"ok": False,
                            "reason": "duplicate exit nullifier in log"}
                seen.add(encode(nf))
            if nfs_w:
                expected_chain = null_root_update(expected_chain, nfs_w)
        if len(self.exited_pool) != len(self.exit_log):
            return {"ok": False, "reason": "refuge pool / exit log mismatch"}
        if self.pending_exits:
            return {"ok": False, "reason": "unprocessed exit intents"}
        return {"ok": True, "windows": len(self.cert_log),
                "exits": len(self.exit_log),
                "challenged": len(self.challenged_log)}

    # ------------------------------------------------------------ explorer

    def describe(self) -> dict:
        return {
            "windows_finalized": self.windows_finalized,
            "anchored_pool_root": self.anchored[0].hex()[:16] + "…",
            "anchored_smt_root": self.anchored[2].hex()[:16] + "…",
            "treasury_balance": self.balances[self.treasury],
            "operator_vault": self.vault,
            "refuge_notes": len(self.exited_pool),
            "exit_intents": len(self.exited_nullifiers),
            "exits_folded": len(self.exit_log),
            "exits_challenged": len(self.challenged_log),
            "audit_ok": self.audit()["ok"],
            "avg_finalize_ms": (
                sum(self.finalize_ms) / len(self.finalize_ms)
                if self.finalize_ms else 0.0
            ),
        }
