"""Quanta devnet-0: a multi-node testnet over the simulated network.

What runs (all as separate nodes with inboxes, no direct method calls
between tiers):
  * sequencer  — the aggregation-tier operator (SLH-lite stateless key);
                 receives TX / DEPOSIT over the network, seals windows,
                 broadcasts CERT + WINDOW_DATA (the DA blob)
  * l1-*       — full settlement nodes: each independently finalizes
                 certificates (one stateless signature + three roots), folds
                 exits, verifies challenges; gossip re-broadcasts certs so
                 partitioned peers catch up; every rejection is an ALERT
  * l1-alpha   — additionally syncs L2 nullifiers from broadcast tx data
                 and can therefore challenge fraudulent exits TRUSTLESSLY
                 (own SMT membership proof against the anchored root)
  * wallets    — users: submit txs over the network, scan WINDOW_DATA
                 (Monero-style), rebuild the note pool + commitment tree
                 from broadcast data, and file exit intents from DA alone
  * faucet     — drips testnet QUA as confidential notes, capped per user

Consensus honesty: there is none — devnet-0 is trusted-operator mode with
monitoring: every node verifies independently and the Testnet's
consistency check asserts all nodes converge to the same anchored state.
A fork would show up as consistency failure + alerts, not as a resolution.
BFT consensus is explicitly out of scope (DESIGN.md §24).

Snapshot/restore: devnet state pickles to a file — ops rehearsal for
restarts.  Snapshots are DEVNET ARTIFACTS: never load one you did not
write (pickle executes no code here, but treat them as trusted anyway).
"""
from __future__ import annotations

import json
import os
import pickle

from .hashing import shake, encode, decode
from .lattice import commit
from .notes import nullifier
from .notetree import NoteTree, leaf_of, DEPTH
from .nulltree import NullifierSet
from .settlement import SettlementChain, exit_aux
from .wallet import Wallet
from .aggregator import AggregationLayer, cert_hash
from .net import SimNet
from . import erasure


# ---------------------------------------------------------------------------
# DA collector: reconstruct window data from any k of n erasure shares
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Tx wire codec: canonical-encodable form of a full transaction (the DA
# blob must be hash-encodable bytes; the in-process sim otherwise passes
# Python dicts directly over the "wire")
# ---------------------------------------------------------------------------

def tx_to_wire(tx) -> list:
    t = tx["type"]
    outs = []
    for o in tx["outputs"]:
        r2 = o.get("range2")
        if r2 is not None:                       # two-asset output (v0.10)
            rf = [r2["c1"], r2["c2"], r2["bits1"], r2["bits2"],
                  r2["sum1"], r2["sum2"]]
        else:
            r = o["range"]
            rf = [r["cms"], r["bits"], r["sum"]]
        outs.append([o["cm"], o.get("script_hash"), o["tag"], rf,
                     o["payload"]])
    if t == "MINT":
        return [b"TW-MINT", tx["account"], tx["total"], outs,
                tx["total_proof"], tx["sig"]]
    if t == "MINT2":
        return [b"TW-M2", tx["account"], tx["total1"], tx["total2"], outs,
                tx["total_proof"], tx["sig"]]
    if t == "SPEND":
        return [b"TW-SPEND", tx["ring"], tx["nullifier"], tx["fee"], outs,
                tx["spend_proof"]]
    if t == "SWAP":
        return [b"TW-SWAP", tx["in1"], tx["in1_tag"], tx["pool_in"],
                tx["pool_tag"], tx["nfs"], tx["fee"], outs,
                tx["conservation_proof"], tx["binding_proofs"]]
    if t != "SCRIPT_SPEND":
        raise ValueError(f"unknown tx type for wire: {t!r}")
    return [b"TW-SS", tx["input_cm"], tx["input_tag"], tx["script"],
            tx["nullifier"], tx["fee"], outs, tx["spend_proof"], tx["args"]]


def _outs_from_wire(wire_outs):
    outs = []
    for cm, sh_, tg, rf, payload in wire_outs:
        if len(rf) == 6:                         # two-asset output
            outs.append({"cm": cm, "tag": tg,
                         "range2": {"c1": rf[0], "c2": rf[1],
                                    "bits1": rf[2], "bits2": rf[3],
                                    "sum1": rf[4], "sum2": rf[5]},
                         "payload": payload})
        else:
            outs.append({"cm": cm, "script_hash": sh_, "tag": tg,
                         "range": {"cms": rf[0], "bits": rf[1],
                                   "sum": rf[2]},
                         "payload": payload})
    return outs


def tx_from_wire(w) -> dict:
    tag = w[0]
    if tag == b"TW-MINT":
        return {"type": "MINT", "account": w[1], "total": w[2],
                "outputs": _outs_from_wire(w[3]),
                "total_proof": w[4], "sig": w[5]}
    if tag == b"TW-M2":
        return {"type": "MINT2", "account": w[1], "total1": w[2],
                "total2": w[3], "outputs": _outs_from_wire(w[4]),
                "total_proof": w[5], "sig": w[6]}
    if tag == b"TW-SPEND":
        return {"type": "SPEND", "ring": w[1], "nullifier": w[2],
                "fee": w[3], "outputs": _outs_from_wire(w[4]),
                "spend_proof": w[5]}
    if tag == b"TW-SWAP":
        return {"type": "SWAP", "in1": w[1], "in1_tag": w[2],
                "pool_in": w[3], "pool_tag": w[4], "nfs": w[5],
                "fee": w[6], "outputs": _outs_from_wire(w[7]),
                "conservation_proof": w[8], "binding_proofs": w[9]}
    if tag == b"TW-SS":
        return {"type": "SCRIPT_SPEND", "input_cm": w[1],
                "input_tag": w[2], "script": w[3], "nullifier": w[4],
                "fee": w[5], "outputs": _outs_from_wire(w[6]),
                "spend_proof": w[7], "args": w[8]}
    raise ValueError(f"bad wire tag {tag!r}")


def window_data_bytes(txs) -> bytes:
    """The canonical DA blob for a window."""
    return encode([tx_to_wire(t) for t in txs])


def window_txs_from_data(data: bytes):
    return [tx_from_wire(w) for w in decode(data)]


# ---------------------------------------------------------------------------
# DA collector: reconstruct window data from any k of n erasure shares
# ---------------------------------------------------------------------------

class DACollector:
    """Mixin for nodes receiving DA_SHARE broadcasts: collects shares per
    window, reconstructs from any k of n (erasure.py), verifies against the
    data root, and hands the txs to the host's window handler exactly as a
    direct WINDOW_DATA would.  Re-processing is guarded (idempotent)."""

    def _da_init(self):
        self.da_shares = {}       # window -> {x_j: share}
        self.da_done = set()      # windows already reconstructed

    def _on_da_share(self, msg):
        w = msg["window"]
        slot = self.da_shares.setdefault(w, {})
        slot[msg["j"]] = msg["share"]     # keep collecting (even if done)
        if w in self.da_done or len(slot) < msg["k"]:
            return
        data = erasure.reconstruct(list(slot.values()), msg["root"])
        if data is None:
            return                  # not enough VALID shares yet
        self.da_done.add(w)
        self._on_window_data(w, window_txs_from_data(data))

AGG_NAME = "sequencer"
FAUCET_NAME = "faucet"
FAUCET_DRIP = 25
FAUCET_CAP = 150          # per wallet, over the faucet's lifetime


# ---------------------------------------------------------------------------
# Wallet-side view of L2, rebuilt purely from broadcast data (the DA blob):
# pool metadata for decoy sampling, the note-commitment tree for exit
# witnesses, and the current window index.  .submit() is the networked
# replacement for the in-process ledger's submit.
# ---------------------------------------------------------------------------

class PoolView:
    def __init__(self, net, name):
        self.net = net
        self.name = name
        self.pool = {}                  # encode(cm) -> {script_hash, tag, created}
        self.window_idx = 0             # last sealed window seen
        self.tree = NoteTree(DEPTH)
        self.leaf_index = {}

    def submit(self, tx):
        self.net.send(self.name, AGG_NAME, {"kind": "TX", "tx": tx})

    def update(self, window: int, txs):
        for tx in txs:
            for out in tx["outputs"]:
                key = encode(out["cm"])
                self.pool[key] = {
                    "script_hash": out["script_hash"],
                    "tag": list(out["tag"]),
                    "created": window,
                }
                self.leaf_index[key] = self.tree.append(leaf_of(key))
        self.window_idx = window

    def witness(self, cm):
        idx = self.leaf_index.get(encode(cm))
        if idx is None:
            raise ValueError("note not in synced pool view")
        return idx, self.tree.witness(idx)


class WalletNode(DACollector):
    def __init__(self, net, wallet: Wallet):
        self.net = net
        self.name = f"wallet-{wallet.name}"
        self.wallet = wallet
        self.view = PoolView(net, self.name)
        self.l1_window = 0             # from CERT broadcasts
        self._da_init()

    def on_message(self, msg):
        k = msg["kind"]
        if k == "WINDOW_DATA":
            self._on_window_data(msg["window"], msg["txs"])
        elif k == "DA_SHARE":
            self._on_da_share(msg)
        elif k == "CERT":
            self.l1_window = msg["cert"]["core"][1]

    def _on_window_data(self, window: int, txs):
        self.view.update(window, txs)
        for tx in txs:
            self.wallet.scan(tx)

    # ------------------------------------------------------------- actions

    def pay(self, to_wallet, value: int, fee: int = 2):
        return self.wallet.send_private(self.view,
                                       to_wallet.wallet.address(), value, fee)

    def request_faucet(self, amount: int = FAUCET_DRIP):
        self.net.send(self.name, FAUCET_NAME,
                      {"kind": "FAUCET_REQ", "address": self.wallet.address(),
                       "amount": amount})

    def deposit(self, amount: int):
        msg = encode([b"DEPOSIT", self.wallet.sig.pub, amount,
                      self.view.window_idx])
        sig = self.wallet.sign_message(msg)
        self.net.send(self.name, AGG_NAME,
                      {"kind": "DEPOSIT", "account": self.wallet.sig.pub,
                       "amount": amount, "sig": sig})

    def file_exit(self, note_key):
        """File an exit intent — entirely from broadcast data: witness from
        the synced note tree, proofs from the wallet's secrets."""
        note = self.wallet.notes[note_key]
        cm = commit(note["v"], note["r"])
        index, path = self.view.witness(cm)
        aux = exit_aux(encode(cm), self.l1_window)
        _, range_proof, nf_proof = self.wallet.build_exit_proofs(note, aux)
        self.net.broadcast(self.name, {
            "kind": "EXIT_INTENT",
            "note": {"nf_seed": note["nf_seed"],
                     "script_hash": note["script_hash"]},
            "cm": list(cm), "index": index, "path": path,
            "range_proof": range_proof, "nf_proof": nf_proof,
        })
        self.wallet.notes.pop(note_key, None)

    def fraud_exit(self, saved_note):
        """File an exit intent for a note ALREADY SPENT on L2 (kept secrets).
        The intent itself verifies — catching it is the challenger's job."""
        note = saved_note
        cm = commit(note["v"], note["r"])
        index, path = self.view.witness(cm)
        aux = exit_aux(encode(cm), self.l1_window)
        _, range_proof, nf_proof = self.wallet.build_exit_proofs(note, aux)
        self.net.broadcast(self.name, {
            "kind": "EXIT_INTENT",
            "note": {"nf_seed": note["nf_seed"],
                     "script_hash": note["script_hash"]},
            "cm": list(cm), "index": index, "path": path,
            "range_proof": range_proof, "nf_proof": nf_proof,
        })


# ---------------------------------------------------------------------------
# Aggregator (sequencer) and faucet
# ---------------------------------------------------------------------------

class AggregatorNode:
    def __init__(self, net, operator_seed: bytes, da=None):
        """da = (k, n) switches the sequencer to DA-market mode: window
        data is published as n erasure-coded shares instead of a direct
        WINDOW_DATA broadcast (nodes reconstruct from any k)."""
        self.net = net
        self.name = AGG_NAME
        self.impl = AggregationLayer("sequencer", operator_seed)
        self.da = da
        self.errors = []
        # exit-intent tracking for FORCED ABSORPTION: the operator reads the
        # public intent/challenge messages and folds the same nullifiers L1
        # folds — otherwise its next certificate is invalid (§19).
        self.window_intents = []        # filed during the current window
        self.last_fold = []             # filed during the previous window

    def on_message(self, msg):
        k = msg["kind"]
        try:
            if k == "TX":
                self.impl.submit(msg["tx"])
            elif k == "DEPOSIT":
                self.impl.deposit(msg["account"], msg["amount"], msg["sig"])
        except ValueError as e:
            self.errors.append(f"{k} rejected: {e}")
        if k == "EXIT_INTENT":
            self.window_intents.append(
                nullifier(msg["note"]["nf_seed"]))
        elif k == "CHALLENGE":
            nf = msg["nf"]
            for lst in (self.window_intents, self.last_fold):
                if nf in lst:
                    lst.remove(nf)      # voided — L1 will not fold it

    def seal_and_broadcast(self):
        # absorb what L1 folded at the last finalize (mechanical duty)
        if self.last_fold:
            try:
                self.impl.absorb_exits(self.last_fold)
            except ValueError as e:
                self.errors.append(f"absorption failed: {e}")
            self.last_fold = []
        rep = self.impl.seal_window()
        self.last_fold = self.window_intents
        self.window_intents = []
        cert = rep["cert"]
        self.net.broadcast(self.name, {"kind": "CERT", "cert": cert})
        if self.da:
            k, n = self.da
            data = window_data_bytes(rep["accepted_txs"])
            shares, root = erasure.encode(data, k, n)
            for sh in shares:
                j = int.from_bytes(sh[20:24], "little")
                self.net.broadcast(self.name, {
                    "kind": "DA_SHARE", "window": self.impl.window_idx,
                    "j": j, "share": sh, "root": root, "k": k, "n": n})
        else:
            self.net.broadcast(self.name, {
                "kind": "WINDOW_DATA", "window": self.impl.window_idx,
                "txs": rep["accepted_txs"],
            })
        return rep


class FaucetNode:
    def __init__(self, net, wallet: Wallet):
        self.net = net
        self.name = FAUCET_NAME
        self.wallet = wallet
        self.view = PoolView(net, self.name)
        self.drips = {}                 # wallet name -> total dripped

    def on_message(self, msg):
        if msg["kind"] != "FAUCET_REQ":
            return
        who = msg["from"]
        amount = msg.get("amount", FAUCET_DRIP)
        if self.drips.get(who, 0) + amount > FAUCET_CAP:
            return                      # over cap — silently ignored (or deny msg)
        self.drips[who] = self.drips.get(who, 0) + amount
        self.wallet.mint(self.view, [(msg["address"], amount)])


# ---------------------------------------------------------------------------
# Full settlement nodes (L1 verifiers); optionally L2-syncing challengers
# ---------------------------------------------------------------------------

class FullNode(DACollector):
    def __init__(self, net, name, operator_pub, treasury_pub, supply,
                 sync_l2: bool = False):
        self.net = net
        self.name = name
        self.chain = SettlementChain(operator_pub, treasury_pub, supply)
        self.alerts = []               # (window, message) — every rejection
        self.seen_certs = set()
        self.last_cert = None
        self.sync_l2 = sync_l2
        self.nullset = NullifierSet() if sync_l2 else None
        self.exit_intents = []
        self._da_init()

    def on_message(self, msg):
        k = msg["kind"]
        if k == "DA_SHARE":
            self._on_da_share(msg)
            return
        if k == "CERT":
            cert = msg["cert"]
            ch = cert_hash(cert["core"])
            if ch in self.seen_certs:
                return
            self.seen_certs.add(ch)
            try:
                self.chain.finalize(cert)
                self.last_cert = cert
            except ValueError as e:
                self.alerts.append((self.chain.window_idx, f"cert rejected: {e}"))
                return
            # gossip: re-broadcast once so partitioned peers catch up
            self.net.broadcast(self.name, msg)
        elif k == "EXIT_INTENT":
            self.exit_intents.append(msg)
            try:
                self.chain.exit_note(
                    msg["note"], msg["path"], msg["index"],
                    msg["range_proof"], msg["cm"], msg["nf_proof"])
            except ValueError as e:
                text = str(e)
                if "already" not in text:      # duplicates are benign
                    self.alerts.append((self.chain.window_idx,
                                        f"exit intent rejected: {e}"))
        elif k == "WINDOW_DATA":
            self._on_window_data(msg["window"], msg["txs"])
        elif k == "CHALLENGE":
            # a challenge is itself an L1 message: every node verifies the
            # membership proof against ITS OWN anchored root before voiding
            ok = self.chain.challenge_exit_trustless(
                msg["nf"], msg["idx"], msg["path"])
            if not ok:
                self.alerts.append((self.chain.window_idx,
                                    "challenge proof invalid — ignored"))

    def _on_window_data(self, window: int, txs):
        if self.sync_l2:
            for tx in txs:
                if tx["type"] != "MINT":
                    self.nullset.add(tx["nullifier"])

    # ------------------------------------------------------------- actions

    def challenge(self, nf):
        """Trustless challenge: build a membership proof from THIS node's
        own SMT (rebuilt from broadcast tx data) and GOSSIP it — every L1
        node verifies the proof and voids the intent independently."""
        if not self.sync_l2:
            raise RuntimeError("node does not sync L2 nullifiers")
        idx, path = self.nullset.membership_proof(nf)
        self.net.broadcast(self.name, {"kind": "CHALLENGE", "nf": nf,
                                      "idx": idx, "path": path})
        return self.chain.challenge_exit_trustless(nf, idx, path)

    def challenge_last_intent(self):
        """Challenge the most recent exit intent if its nullifier is in the
        L2 spent set (fraud detection)."""
        if not self.exit_intents:
            return False
        msg = self.exit_intents[-1]
        nf = nullifier(msg["note"]["nf_seed"])
        return self.challenge(nf)

    def announce_last_cert(self):
        if self.last_cert is not None:
            self.net.broadcast(self.name,
                               {"kind": "CERT", "cert": self.last_cert})


# ---------------------------------------------------------------------------
# The testnet itself
# ---------------------------------------------------------------------------

class Testnet:
    def __init__(self,
                 full_names=("l1-alpha", "l1-beta", "l1-gamma"),
                 wallet_names=("alice", "bob", "carol", "eve"),
                 operator_seed=b"devnet0-operator-seed",
                 faucet_seed=b"devnet0-faucet-seed",
                 supply: int = 21_000_000,
                 faucet_fund: int = 100_000,
                 latency: int = 1,
                 drop_rate: float = 0.0,
                 net_seed: int = 7,
                 da: tuple | None = None,
                 dandelion: bool = False,
                 stem_hops: int = 4):
        self.net = SimNet(latency=latency, drop_rate=drop_rate,
                          seed=net_seed, dandelion=dandelion,
                          stem_hops=stem_hops)
        self.agg = AggregatorNode(self.net, operator_seed, da=da)
        self.net.connect(self.agg)
        self.faucet = FaucetNode(self.net, Wallet("faucet", seed=faucet_seed))
        self.net.connect(self.faucet)
        # bootstrap the faucet's mirror funds (pre-network, window 0)
        msg = encode([b"DEPOSIT", self.faucet.wallet.sig.pub, faucet_fund, 0])
        self.agg.impl.deposit(self.faucet.wallet.sig.pub, faucet_fund,
                              self.faucet.wallet.sign_message(msg))
        self.full = {}
        for i, n in enumerate(full_names):
            node = FullNode(self.net, n, self.agg.impl.operator_pub,
                            self.faucet.wallet.sig.pub, supply,
                            sync_l2=(i == 0))       # first node = challenger
            self.net.connect(node)
            self.full[n] = node
        self.wallets = {}
        for n in wallet_names:
            w = WalletNode(self.net, Wallet(n, seed=shake(b"DEVNET", n.encode())))
            self.net.connect(w)
            self.wallets[n] = w

    # ------------------------------------------------------------ window loop

    def window(self):
        self.net.pump()
        rep = self.agg.seal_and_broadcast()
        self.net.pump()
        return rep

    # ------------------------------------------------------------ monitoring

    def consistency(self) -> dict:
        states = {}
        for n, f in self.full.items():
            c = f.chain
            states[n] = (c.window_idx, c.prev_cert_hash, tuple(c.anchored))
        ok = len(set(states.values())) == 1
        return {"ok": ok,
                "nodes": {n: {"window": s[0],
                              "pool_root": s[2][0].hex()[:12] + "…",
                              "chain_root": s[2][1].hex()[:12] + "…",
                              "smt_root": s[2][2].hex()[:12] + "…"}
                          for n, s in states.items()}}

    def alerts(self):
        return {n: f.alerts for n, f in self.full.items() if f.alerts}

    def net_stats(self):
        return self.net.stats()

    # ------------------------------------------------------------ persistence

    def snapshot(self, path):
        """Pickle the whole devnet state.  DEVNET ARTIFACT ONLY — treat
        snapshot files as trusted data."""
        subs = self.agg.impl.subscribers
        self.agg.impl.subscribers = []
        data = {
            "version": 1,
            "full_names": list(self.full),
            "wallet_names": list(self.wallets),
            "agg": self.agg.impl,
            "agg_errors": self.agg.errors,
            "faucet": {"wallet": self.faucet.wallet, "drips": self.faucet.drips,
                       "view": _view_data(self.faucet.view)},
            "chains": {n: f.chain for n, f in self.full.items()},
            "node_meta": {n: {"sync_l2": f.sync_l2, "alerts": f.alerts,
                               "seen": f.seen_certs, "last": f.last_cert,
                               "intents": f.exit_intents}
                          for n, f in self.full.items()},
            "wallets": {n: {"wallet": w.wallet, "view": _view_data(w.view),
                            "l1_window": w.l1_window}
                        for n, w in self.wallets.items()},
        }
        with open(path, "wb") as fh:
            pickle.dump(data, fh)
        self.agg.impl.subscribers = subs
        return os.path.getsize(path)

    @classmethod
    def from_snapshot(cls, path, latency: int = 1, drop_rate: float = 0.0,
                      net_seed: int = 7) -> "Testnet":
        with open(path, "rb") as fh:
            data = pickle.load(fh)
        tn = cls(full_names=data["full_names"],
                 wallet_names=data["wallet_names"],
                 faucet_seed=b"unused",       # overwritten below
                 latency=latency, drop_rate=drop_rate, net_seed=net_seed)
        tn.agg.impl = data["agg"]
        tn.agg.errors = data["agg_errors"]
        tn.faucet.wallet = data["faucet"]["wallet"]
        tn.faucet.drips = data["faucet"]["drips"]
        _load_view(tn.faucet.view, data["faucet"]["view"])
        for n, chain in data["chains"].items():
            f = tn.full[n]
            f.chain = chain
            meta = data["node_meta"][n]
            f.sync_l2 = meta["sync_l2"]
            f.alerts = meta["alerts"]
            f.seen_certs = meta["seen"]
            f.last_cert = meta["last"]
            f.exit_intents = meta["intents"]
            f.nullset = NullifierSet() if f.sync_l2 else None
        for n, wd in data["wallets"].items():
            w = tn.wallets[n]
            w.wallet = wd["wallet"]
            w.l1_window = wd["l1_window"]
            _load_view(w.view, wd["view"])
        return tn

    # ------------------------------------------------------------ explorer

    def write_explorer(self, path):
        c0 = next(iter(self.full.values())).chain
        payload = {
            "network": "quanta-devnet-0",
            "windows": c0.windows_finalized,
            "consistency": self.consistency()["ok"],
            "pool_notes": len(self.agg.impl.pool),
            "nullifiers": len(self.agg.impl.nullifiers),
            "treasury": c0.balances[c0.treasury],
            "vault": c0.vault,
            "exits_folded": len(c0.exit_log),
            "exits_challenged": len(c0.challenged_log),
            "refuge_notes": len(c0.exited_pool),
            "faucet_drips": sum(self.faucet.drips.values()),
            "nodes": [{
                "name": n, "role": "full node" + (
                    " · L2 sync (challenger)" if f.sync_l2 else ""),
                "window": f.chain.window_idx,
                "finalized": f.chain.windows_finalized,
                "alerts": len(f.alerts),
                "refuge": len(f.chain.exited_pool),
            } for n, f in self.full.items()],
            "cert_chain": [{
                "window": w,
                "pool_root": (sb[0] or b"").hex()[:16],
                "chain_root": (sb[1] or b"").hex()[:16],
                "smt_root": (sb[2] or b"").hex()[:16],
            } for (w, sb, sa) in c0.cert_log],
            "alerts": {n: [f"window {a[0]}: {a[1]}" for a in f.alerts]
                       for n, f in self.full.items() if f.alerts},
        }
        html = EXPLORER_TEMPLATE.replace("__DATA__", json.dumps(payload))
        with open(path, "w") as fh:
            fh.write(html)
        return os.path.getsize(path)


def _view_data(view):
    return {"pool": view.pool, "window": view.window_idx,
            "tree": view.tree, "leaf_index": view.leaf_index}


def _load_view(view, data):
    view.pool = data["pool"]
    view.window_idx = data["window"]
    view.tree = data["tree"]
    view.leaf_index = data["leaf_index"]


# ---------------------------------------------------------------------------
# Self-contained static explorer page (inline CSS/JS, no external deps)
# ---------------------------------------------------------------------------

EXPLORER_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Quanta devnet-0 explorer</title>
<style>
:root{--bg:#0b0f14;--card:#121822;--line:#1f2937;--fg:#dbe4ee;--dim:#7b8a9c;
--ok:#34d399;--bad:#f87171;--acc:#60a5fa}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--fg);font:14px/1.5 ui-monospace,
Menlo,Consolas,monospace;padding:24px}
h1{font-size:18px;margin-bottom:2px} .sub{color:var(--dim);margin-bottom:20px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
gap:12px;margin-bottom:24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:14px}
.card .v{font-size:20px;color:var(--acc)} .card .l{color:var(--dim);
font-size:11px;text-transform:uppercase;letter-spacing:.08em}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px}
.ok{background:rgba(52,211,153,.15);color:var(--ok)}
.bad{background:rgba(248,113,113,.15);color:var(--bad)}
table{width:100%;border-collapse:collapse;background:var(--card);
border:1px solid var(--line);border-radius:10px;overflow:hidden;margin-bottom:20px}
th,td{padding:8px 12px;text-align:left;border-bottom:1px solid var(--line)}
th{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.08em}
td{font-size:12px} .mono{color:var(--acc)}
h2{font-size:13px;color:var(--dim);text-transform:uppercase;
letter-spacing:.08em;margin:18px 0 8px}
footer{color:var(--dim);font-size:11px;margin-top:24px}
</style></head><body>
<h1>Quanta devnet-0 · testnet explorer</h1>
<div class="sub">post-quantum private smart-contract cash · simulated P2P ·
trusted-operator mode with independent verification by every full node</div>
<div id="root"></div>
<footer>Devnet artifact — toy parameters (DESIGN.md §9). Snapshot of the
in-memory state at generation time; refresh by re-running demo3.py.</footer>
<script>
const DATA = __DATA__;
const root = document.getElementById('root');
const stat = (l, v) => `<div class="card"><div class="l">${l}</div>
<div class="v">${v}</div></div>`;
root.innerHTML =
  `<div class="grid">` +
  stat('windows finalized', DATA.windows) +
  stat('note pool', DATA.pool_notes) +
  stat('nullifiers', DATA.nullifiers) +
  stat('exits folded', DATA.exits_folded) +
  stat('exits challenged', DATA.exits_challenged) +
  stat('refuge notes', DATA.refuge_notes) +
  stat('treasury (QUA)', DATA.treasury.toLocaleString()) +
  stat('operator vault', DATA.vault) +
  stat('faucet dripped', DATA.faucet_drips) +
  stat('node consensus',
    `<span class="badge ${DATA.consistency ? 'ok' : 'bad'}">` +
    `${DATA.consistency ? 'all nodes agree' : 'DIVERGED'}</span>`) +
  `</div>
  <h2>nodes</h2>
  <table><tr><th>node</th><th>role</th><th>window</th><th>finalized</th>
  <th>alerts</th><th>refuge</th></tr>` +
  DATA.nodes.map(n => `<tr><td class="mono">${n.name}</td><td>${n.role}</td>
  <td>${n.window}</td><td>${n.finalized}</td><td>${n.alerts}</td>
  <td>${n.refuge}</td></tr>`).join('') + `</table>
  <h2>certificate chain (anchored roots per window)</h2>
  <table><tr><th>window</th><th>pool root</th><th>null chain root</th>
  <th>nullifier SMT root</th></tr>` +
  DATA.cert_chain.map(c => `<tr><td>${c.window}</td>
  <td class="mono">${c.pool_root}…</td><td class="mono">${c.chain_root}…</td>
  <td class="mono">${c.smt_root}…</td></tr>`).join('') + `</table>` +
  (Object.keys(DATA.alerts).length ?
    `<h2>alerts</h2><table><tr><th>node</th><th>event</th></tr>` +
    Object.entries(DATA.alerts).flatMap(([n, list]) =>
      list.map(a => `<tr><td class="mono">${n}</td><td>${a}</td></tr>`)
    ).join('') + `</table>` : ``);
</script></body></html>
"""
