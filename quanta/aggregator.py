"""The aggregation tier: N private transactions in, ONE certificate out.

This is the piece that keeps a post-quantum chain's block times and gas
limits intact despite proofs that are 10-100x heavier than pre-quantum
ones.  The aggregator (in production: an operator/prover network; here: a
single node) does all the Θ(N) work OFF the settlement layer:

  * queue:      transactions are submitted instantly (cheap syntax only)
  * seal_window():
      Phase A — verify every sigma statement of the window with ONE folded
                 linear equation (lattice.batch_verify_or); the per-tx
                 sequential cost is measured too, as the naive-L1 baseline
      Phase B — state checks (pool membership, nullifier freshness, mint
                 signatures/one-time leaves, VM scripts) + apply + notify
      Cert    — sign {window, prev hash, state roots before/after, tx root,
                 accounting} with the operator's XMSS key

The settlement layer then verifies the certificate in O(1): one hash-based
signature + two root comparisons — INDEPENDENT of how many transactions the
window carried.  The work is not eliminated (physics forbids that); it is
moved off every full node's critical path, done once, and parallelizable.

Trust model (see DESIGN.md Part II): trusted-operator here; optimistic
(fraud window) and zk (recursive STARK) upgrade paths preserve the exact
same certificate interface.  Data availability for the tx payloads is a
separate blob market — the certificate itself is ~5 KB regardless of N.

EXITS are non-cooperative (settlement.py): L1 folds surviving exit
nullifiers into the anchored null-root itself, and the next certificate's
state_before must match — so the operator MUST absorb them (absorb_exits)
or produce invalid certificates.  Fraudulent exits (note already spent on
L2) are challenged during the one-window delay and voided.

State roots (three, anchored per certificate):
  pool_root   — incremental note-commitment tree (notetree.py); exit
                witnesses are proven against the anchored root
  null_root   — hash-chain accumulator over nullifiers: the only root L1
                can FOLD exit nullifiers into (absorption enforcement)
  nullset_root— sparse Merkle tree over the nullifier set (nulltree.py):
                membership proofs let ANY party challenge a fraudulent
                exit trustlessly; non-membership proofs give users
                freshness ("not yet spent on L2").  Attested by the
                operator signature (zk mode would prove it — §21).
"""
from __future__ import annotations

import os
import time

from .hashing import shake, encode, i2b
from .lattice import (
    A, batch_verify_or, verify_or, range_proof_items, M_comb, MAX_VALUE,
    MAX_FEE, KDIM,
)
from .notetree import NoteTree, verify_witness, leaf_of, empty_root, DEPTH
from .nulltree import NullifierSet
from . import sphincs
from . import sig as xsig
from . import tx as TX
from . import vm as VM

NULL_GENESIS = shake(b"NULL-ROOT-GENESIS", outlen=32)
CERT_DOMAINS = {
    "sighash": b"CERT-SIGHASH",
    "id": b"CERT-ID",
}


def cert_sighash(core) -> bytes:
    return shake(CERT_DOMAINS["sighash"], encode(core), outlen=32)


def cert_hash(core) -> bytes:
    return shake(CERT_DOMAINS["id"], encode(core), outlen=32)


def null_root_update(prev: bytes, nfs) -> bytes:
    return shake(b"NULL-ROOT", prev, encode(sorted(nfs)), outlen=32)


def collect_items(tx):
    """All (proof, targets, aux[, matrix]) sigma statements of a transaction."""
    try:
        sh = TX.sighash(tx)
        items = []
        t = tx["type"]
        if t == "MINT":
            items.append((
                tx["total_proof"],
                [TX.mint_total_target(tx["outputs"], tx["total"])],
                shake(b"MINT-TOTAL", sh),
            ))
        elif t == "SPEND":
            items.append((
                tx["spend_proof"],
                TX.ring_combined_targets(tx["ring"], tx["outputs"], tx["fee"],
                                         tx["nullifier"]),
                shake(b"COMB-AUX", sh),
                M_comb,
            ))
        elif t == "SCRIPT_SPEND":
            items.append((
                tx["spend_proof"],
                [TX.script_combined_target(tx["input_cm"], tx["input_tag"],
                                           tx["outputs"], tx["fee"],
                                           tx["nullifier"])],
                shake(b"COMB-AUX", sh),
                M_comb,
            ))
        else:
            return None
        for i, out in enumerate(tx["outputs"]):
            ritems = range_proof_items(out["range"], out["cm"], TX.out_aux(sh, i))
            if ritems is None:
                return None
            items.extend(ritems)
        return items
    except Exception:
        return None


def tx_data_bytes(tx) -> int:
    """Approximate serialized size of a transaction (data-DA cost)."""
    parts = [TX.core(tx)]
    for key in ("or_proof", "balance_proof", "total_proof"):
        if tx.get(key) is not None:
            parts.append(tx[key])
    outs = []
    for o in tx["outputs"]:
        outs.append([o["cm"], o["script_hash"], o["range"]["cms"],
                     o["range"]["bits"], o["range"]["sum"]])
    parts.append(outs)
    if tx.get("sig") is not None:
        parts.append(tx["sig"])
    return len(encode(parts))


class AggregationLayer:
    """The L2 operator node.  Wallet API-compatible with Ledger where the
    wallets need it: .submit(), .pool, .balances, .subscribe()."""

    def __init__(self, name: str = "aggregator", operator_seed: bytes | None = None):
        self.name = name
        seed = operator_seed or os.urandom(32)
        # STATELESS operator key (SLH-lite): a restarted or concurrently
        # running sequencer cannot double-sign a certificate by re-using
        # XMSS leaf state — the classic operational footgun, removed.
        self.operator = sphincs.SLHKeyPair(seed)
        self.window_idx = 0
        self.prev_cert_hash = b"\x00" * 32
        # L2 state
        self.pool = {}                    # encode(cm) -> {"script_hash": ...}
        self.balances = {}                # transparent mirror (deposits − mints)
        self.nullifiers = set()
        self.null_root = NULL_GENESIS
        self.nullset = NullifierSet()     # SMT over spent nullifiers (proofs)
        self.tree = NoteTree(DEPTH)
        self.leaf_index = {}              # encode(cm) -> tree leaf index
        self.used_sig_leaves = set()      # (account, leaf) — XMSS one-time
        # window buffers
        self.queue = []
        self.deposits = 0                 # deposits queued for current window
        # plumbing
        self.subscribers = []
        self.last_report = None

    # ------------------------------------------------------------ plumbing

    @property
    def operator_pub(self) -> bytes:
        return self.operator.pub

    @property
    def state_roots(self):
        return [self.tree.root(), self.null_root, self.nullset.root()]

    def subscribe(self, wallet):
        self.subscribers.append(wallet)

    # ------------------------------------------------------------ deposits

    def deposit(self, account: bytes, amount: int, sig_blob: bytes) -> None:
        """Bring transparent funds into the L2 mirror (settlement debits the
        real treasury when the window certificate is finalized)."""
        msg = encode([b"DEPOSIT", account, amount, self.window_idx])
        if not xsig.verify_sig_blob(account, msg, sig_blob):
            raise ValueError(f"[{self.name}] deposit signature invalid")
        if amount <= 0:
            raise ValueError("deposit must be positive")
        self.balances[account] = self.balances.get(account, 0) + amount
        self.deposits += amount

    # ------------------------------------------------------------ queueing

    def submit(self, tx) -> None:
        """Queue a transaction for the current window (cheap checks only —
        proof verification is batched at seal time)."""
        t = tx.get("type")
        if t not in ("MINT", "SPEND", "SCRIPT_SPEND"):
            raise ValueError(f"unknown transaction type {t}")
        if not isinstance(tx.get("outputs"), list):
            raise ValueError("transaction has no outputs list")
        self.queue.append(tx)

    # ------------------------------------------------------------ sealing

    def seal_window(self):
        """Verify, apply, and certify the whole window.  Returns report."""
        t_start = time.perf_counter()
        state_before = list(self.state_roots)
        submitted = list(self.queue)

        # ---- Phase A: batched sigma verification over the whole window ----
        per_tx_items = []
        for tx in submitted:
            items = collect_items(tx)
            per_tx_items.append((tx, items))

        def _norm(items):
            """Normalize each statement to (proof, targets, aux, matrix)."""
            out = []
            for it in items or []:
                if len(it) == 4:
                    out.append(it)
                else:
                    out.append((it[0], it[1], it[2], A))
            return out

        flat = [it for (_, items) in per_tx_items if items for it in _norm(items)]

        t0 = time.perf_counter()
        seq_ok = all(verify_or(p, t, a, M) for (p, t, a, M) in flat)
        t_seq = (time.perf_counter() - t0) * 1000

        t0 = time.perf_counter()
        batch_ok = batch_verify_or(flat)
        t_batch = (time.perf_counter() - t0) * 1000

        # isolate invalid transactions (rare path) if the batch failed
        crypto_valid = []
        if batch_ok:
            crypto_valid = [tx for (tx, items) in per_tx_items if items is not None]
        else:
            for tx, items in per_tx_items:
                if items is not None and all(
                    verify_or(p, t, a, M) for (p, t, a, M) in _norm(items)
                ):
                    crypto_valid.append(tx)

        # ---- Phase B: state checks + apply (sequential, cheap) -----------
        t0 = time.perf_counter()
        accepted, rejected = [], []
        window_nfs = []
        mint_total, fee_total = 0, 0
        for tx in crypto_valid:
            try:
                self._state_check(tx, window_nfs)
            except ValueError as e:
                rejected.append((tx["type"], str(e)))
                continue
            self._apply(tx)
            accepted.append(tx)
            if tx["type"] != "MINT":
                window_nfs.append(tx["nullifier"])
                fee_total += tx["fee"]
            else:
                mint_total += tx["total"]
            for w in self.subscribers:
                w.scan(tx)
        t_state = (time.perf_counter() - t0) * 1000

        # (exit nullifiers folded by L1 are absorbed via absorb_exits(),
        #  enforced by the state-before chaining rule — see settlement.py)

        # ---- certificate -------------------------------------------------
        t0 = time.perf_counter()
        tx_hashes = [shake(b"TX-ID", encode(TX.core(t)), outlen=32) for t in accepted]
        txroot = shake(b"TXROOT", b"".join(tx_hashes), outlen=32)
        if window_nfs:
            self.null_root = null_root_update(self.null_root, window_nfs)
        state_after = list(self.state_roots)
        core = [
            b"CERT", self.window_idx + 1, self.prev_cert_hash,
            state_before, state_after, txroot,
            len(accepted), self.deposits, mint_total, fee_total,
        ]
        sighash = cert_sighash(core)
        sig_blob = sphincs.sig_to_blob(self.operator.sign(sighash))
        cert = {"core": core, "sig": sig_blob}
        chash = cert_hash(core)
        t_cert = (time.perf_counter() - t0) * 1000

        # ---- bookkeeping ---------------------------------------------------
        self.window_idx += 1
        self.prev_cert_hash = chash
        self.queue = []
        self.deposits = 0

        txdata = sum(tx_data_bytes(t) for t in accepted)
        cert_bytes = len(encode(core)) + len(sig_blob)
        self.last_report = {
            "window": self.window_idx,
            "submitted": len(submitted),
            "accepted": len(accepted),
            "rejected": rejected,
            "verify_seq_ms": t_seq,
            "verify_batch_ms": t_batch,
            "batch_ok": batch_ok,
            "seq_ok": seq_ok,
            "state_ms": t_state,
            "cert_ms": t_cert,
            "cert_bytes": cert_bytes,
            "txdata_bytes": txdata,
            "cert": cert,
            "state_roots": state_after,
            "accepted_txs": accepted,   # the DA blob: what wallets/sync nodes replay
        }
        return self.last_report

    # ------------------------------------------------------------ state rules

    def _state_check(self, tx, window_nfs) -> None:
        t = tx["type"]
        if t == "MINT":
            account, total = tx["account"], tx["total"]
            if not isinstance(total, int) or total <= 0:
                raise ValueError("bad mint total")
            if self.balances.get(account, 0) < total:
                raise ValueError("insufficient mirror balance for mint")
            if len(tx["outputs"]) * MAX_VALUE < total:
                raise ValueError("mint total exceeds output capacity")
            sh = TX.sighash(tx)
            sig = xsig.blob_to_sig(tx["sig"])
            if (account, sig["leaf"]) in self.used_sig_leaves:
                raise ValueError("XMSS one-time leaf already used")
            if not xsig.verify(account, sh, sig):
                raise ValueError("mint signature invalid")
        elif t == "SPEND":
            if not (2 <= len(tx["ring"]) <= 8):
                raise ValueError("ring size out of range")
            fee = tx["fee"]
            if not isinstance(fee, int) or not (0 <= fee <= MAX_FEE):
                raise ValueError("bad fee")
            nf_enc = encode(tx["nullifier"])
            for (C, T) in tx["ring"]:
                entry = self.pool.get(encode(C))
                if entry is None:
                    raise ValueError("ring member not in L2 note pool")
                if list(T) != list(entry["tag"]):
                    raise ValueError("ring member tag mismatch")
                if entry["script_hash"] is not None:
                    raise ValueError("ring member is script-locked")
            if nf_enc in self.nullifiers or tx["nullifier"] in window_nfs:
                raise ValueError("double spend inside window")
        else:  # SCRIPT_SPEND
            entry = self.pool.get(encode(tx["input_cm"]))
            if entry is None:
                raise ValueError("input note not in L2 pool")
            if list(tx["input_tag"]) != list(entry["tag"]):
                raise ValueError("input tag mismatch")
            if VM.script_hash(tx["script"]) != entry["script_hash"]:
                raise ValueError("script does not match note lock")
            fee = tx["fee"]
            if not isinstance(fee, int) or not (0 <= fee <= MAX_FEE):
                raise ValueError("bad fee")
            nf_enc = encode(tx["nullifier"])
            if nf_enc in self.nullifiers or tx["nullifier"] in window_nfs:
                raise ValueError("double spend inside window")
            try:
                VM.run(tx["script"], tx["args"], self.window_idx,
                       TX.sighash(tx))
            except VM.VMError as e:
                raise ValueError(f"script failed: {e}")

    def _apply(self, tx) -> None:
        for out in tx["outputs"]:
            key = encode(out["cm"])
            self.pool[key] = {"script_hash": out["script_hash"],
                              "tag": list(out["tag"]),
                              "created": self.window_idx + 1}
            self.leaf_index[key] = self.tree.append(leaf_of(key))
        if tx["type"] == "MINT":
            self.balances[tx["account"]] -= tx["total"]
            sig = xsig.blob_to_sig(tx["sig"])
            self.used_sig_leaves.add((tx["account"], sig["leaf"]))
        else:
            self.nullifiers.add(encode(tx["nullifier"]))
            self.nullset.add(tx["nullifier"])

    # ------------------------------------------------------------ exits

    def witness(self, cm):
        """(index, path) for a note commitment — used to exit to L1."""
        key = encode(cm)
        idx = self.leaf_index.get(key)
        if idx is None:
            raise ValueError("note not in L2 pool")
        return idx, self.tree.witness(idx)

    # ------------------------------------------------------------ exits

    def absorb_exits(self, nfs) -> None:
        """Fold L1-recorded exit nullifiers into L2 state.

        This is the operator's MECHANICAL duty, not a cooperative favor:
        L1 amended its anchored null-root with the same set at finalize,
        and the next certificate's state_before must match it or the
        certificate is rejected as stale/forked.  The operator reads
        public data and folds the same set — no trust involved.
        """
        for nf in nfs:
            if encode(nf) in self.nullifiers:
                raise ValueError(
                    "exit nullifier conflicts with an L2 spend — challenge "
                    "the exit intent on L1 instead of absorbing")
            self.nullifiers.add(encode(nf))
            self.nullset.add(nf)
        if nfs:
            self.null_root = null_root_update(self.null_root, nfs)

    # ------------------------------------------------------- nullifier proofs

    def nf_membership_proof(self, nf):
        """(index, path) proving nf ∈ L2 spent set — ANY sync node can
        build this; verification needs only the anchored root.  Used to
        challenge fraudulent exit intents trustlessly."""
        return self.nullset.membership_proof(nf)

    def nf_nonmembership_proof(self, nf):
        """(index, path) proving nf ∉ L2 spent set — user-side freshness."""
        return self.nullset.nonmembership_proof(nf)

    def resync(self, l1_prev_cert_hash: bytes) -> None:
        """After a rejected certificate, re-chain onto L1's last accepted
        one (both are public data)."""
        self.prev_cert_hash = l1_prev_cert_hash

    def challenge_conflicted(self, settle) -> list:
        """Challenge pending exit intents whose notes were already spent
        on L2 (same nullifier).  The operator detects the conflict from
        their own nullifier set during the one-window challenge period;
        L1 voids the intent.  In production ANYONE can do this with a
        nullifier-tree membership proof (roadmap #1).  Returns voided nfs."""
        challenged = []
        for e in list(settle.pending_exits):
            if encode(e["nf"]) in self.nullifiers:
                if settle.challenge_exit(e["nf"]):
                    challenged.append(e["nf"])
        return challenged
