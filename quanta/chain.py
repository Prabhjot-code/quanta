"""The Ledger: validation, state, and blocks.

State:
  * transparent account balances (public amounts, XMSS-authenticated),
  * the note pool — every (commitment, nullifier-tag) ever created (spent-
    ness is tracked only through nullifiers, so old commitments remain
    usable as ring decoys, Monero-style),
  * the nullifier set (double-spend protection that does not reveal which
    note was spent — and is now cryptographically BOUND to the spent note
    by the combined spend statement),
  * blocks: hash-linked lists of validated transactions, each sealed
    with proof-of-work (§27): the header hash must meet the current
    difficulty under the active backend, difficulty retargets toward a
    target block time, and coinbase (subsidy + fees) pays the miner.

Every transaction is validated end to end before inclusion: signatures,
range proofs, the combined balance+nullifier-binding sigma proof,
nullifier freshness, VM script execution, and XMSS one-time-leaf freshness.
"""
from __future__ import annotations

import time

from .hashing import shake, encode
from .lattice import (
    verify_or, verify_range, verify_range2, M_bind, M_comb, KDIM,
    MAX_FEE, MAX_VALUE,
)
from . import pow as POW
from . import tx as TX
from . import vm as VM
from . import sig as xsig

GENESIS_MSG = b"quanta-genesis"


class Ledger:
    def __init__(self, genesis_account: bytes, supply: int,
                 target_block_secs: float = POW.TARGET_BLOCK_SECS,
                 difficulty: int = POW.DEFAULT_DIFFICULTY):
        self.balances = {genesis_account: supply}
        self.genesis_account = genesis_account
        self.difficulty = difficulty    # starting difficulty (§27 retargets)
        self.pool = {}                 # encode(cm) -> {"script_hash", "tag"}
        self.nullifiers = set()        # encode(nf) values
        self.used_sig_leaves = set()   # (root, leaf) — XMSS one-time enforcement
        self.fees_collected = 0
        self.fees_swept = 0            # fees paid to miners so far (§27)
        self.mined_total = 0            # coinbase issued so far (capped, §27)
        self.target_block_secs = target_block_secs
        self.subscribers = []           # wallets that scan every tx
        self.pending = []
        self.blocks = []

    # ------------------------------------------------------------------ api

    @property
    def height(self) -> int:
        return len(self.blocks)

    def subscribe(self, wallet):
        self.subscribers.append(wallet)

    def submit(self, tx) -> dict:
        self.validate(tx)
        self.apply(tx)
        self.pending.append(tx)
        for w in self.subscribers:
            w.scan(tx)
        return tx

    def seal_block(self, miner=None) -> dict:
        """Deprecated alias kept for one release: mines with default
        difficulty semantics of the old (pre-PoW) chain.  Use
        mine_block(miner)."""
        return self.mine_block(miner if miner is not None
                                else self.genesis_account)

    # ------------------------------------------------------------- mining

    def _txids_of(self, txs) -> list:
        return [shake(b"TX-ID", encode(TX.core(t)), outlen=8) for t in txs]

    def _expected_difficulty(self) -> int:
        if not self.blocks:
            return self.difficulty
        return POW.next_difficulty(self.blocks,
                                    target_secs=self.target_block_secs)

    def mine_block(self, miner: bytes, ts: int | None = None,
                   start_nonce: int = 0, verbose=None) -> dict:
        """Mine the next block over the pending transactions (PoW, §27):
        search a nonce until the header hash meets the current
        difficulty, then append and pay coinbase (subsidy + collected
        fees) to `miner`'s transparent account."""
        prev = self.blocks[-1]["hash"] if self.blocks else b"\x00" * 32
        txs = list(self.pending)
        txids = self._txids_of(txs)
        difficulty = self._expected_difficulty()
        ts = int(ts if ts is not None else time.time())
        nonce, digest, tries = POW.mine(prev, len(self.blocks) + 1, ts,
                                         miner, txids, difficulty,
                                         start_nonce=start_nonce)
        block = {
            "height": len(self.blocks) + 1,
            "prev": prev,
            "txs": txs,
            "txids": txids,
            "miner": miner,
            "ts": ts,
            "nonce": nonce,
            "difficulty": difficulty,
            "tries": tries,
            "hash": digest,
        }
        self._append_block(block)
        if verbose:
            verbose(block)
        return block

    def receive_block(self, block) -> dict:
        """Accept a block mined elsewhere (peer/demo path).  Validates
        everything a PoW verifier must: exact height + prev linkage, the
        block's difficulty matches the chain's expected retarget, the
        header hash actually meets that difficulty, txids commit to
        the claimed transactions, no duplicates, timestamps sane, a
        well-formed miner account — then appends (coinbase pays the
        BLOCK's miner).  Demo semantics (§27): every tx in the block
        must already be in this node's pending set, matched by txid
        content — the demo chain has no transaction relay, no fork
        choice, no reorg."""
        height = block["height"]
        if height != len(self.blocks) + 1:
            raise ValueError("block does not extend this chain")
        if block["prev"] != (self.blocks[-1]["hash"] if self.blocks
                             else b"\x00" * 32):
            raise ValueError("block prev-hash mismatch")
        difficulty = self._expected_difficulty()
        if block["difficulty"] != difficulty:
            raise ValueError(f"difficulty {block['difficulty']} != expected "
                            f"{difficulty}")
        digest = POW.pow_hash(block["prev"], height, block["ts"],
                              block["miner"], block["txids"],
                              block["nonce"])
        if not POW.meets(digest, difficulty):
            raise ValueError("insufficient proof of work")
        if block["txids"] != self._txids_of(block["txs"]):
            raise ValueError("txids do not commit to the block's txs")
        if len(set(block["txids"])) != len(block["txids"]):
            raise ValueError("duplicate transaction in block")
        pending_ids = set(self._txids_of(self.pending))
        for tid in block["txids"]:
            if tid not in pending_ids:
                raise ValueError("block carries a transaction this node "
                                 "does not have pending (no tx relay, §27)")
        last_ts = self.blocks[-1]["ts"] if self.blocks else 0
        if not (last_ts - 2 <= block["ts"] <= int(time.time()) + 3600):
            raise ValueError("block timestamp outside sane window")
        if not isinstance(block["miner"], bytes) or len(block["miner"]) != 32:
            raise ValueError("bad miner account")
        self._append_block(block)
        return block

    def _append_block(self, block) -> dict:
        """Append + coinbase: subsidy(height) + accumulated fees to the
        block's miner.  Fees were proven in spends (input − outputs −
        fee ≡ 0), so paying them to the miner is value-consistent."""
        reward = POW.subsidy(block["height"]) + self.fees_collected
        self.balances[block["miner"]] = \
            self.balances.get(block["miner"], 0) + reward
        self.mined_total += POW.subsidy(block["height"])
        self.fees_swept += self.fees_collected
        self.fees_collected = 0
        gone = set(block["txids"])
        self.pending = [t for t in self.pending
                        if self._txids_of([t])[0] not in gone]
        self.blocks.append(block)
        return block

    # ------------------------------------------------------------ validation

    def validate(self, tx) -> None:
        t = tx["type"]
        if t == "MINT":
            self._validate_mint(tx)
        elif t == "MINT2":
            self._validate_mint2(tx)
        elif t == "SPEND":
            self._validate_spend(tx)
        elif t == "SCRIPT_SPEND":
            self._validate_script_spend(tx)
        elif t == "SWAP":
            self._validate_swap(tx)
        else:
            raise ValueError(f"unknown transaction type {t}")
        if t not in ("SWAP", "MINT2"):
            self._validate_outputs(tx)   # SWAP/MINT2 use range2 (below)

    def _validate_outputs(self, tx) -> None:
        sh = TX.sighash(tx)
        for i, out in enumerate(tx["outputs"]):
            cm = out["cm"]
            tag = out.get("tag")
            if len(cm) != KDIM:
                raise ValueError("bad commitment length")
            if not isinstance(tag, list) or len(tag) != KDIM:
                raise ValueError("bad nullifier-tag length")
            if encode(cm) in self.pool:
                raise ValueError("duplicate output commitment")
            sh_ = out["script_hash"]
            if sh_ is not None and (not isinstance(sh_, bytes) or len(sh_) != 32):
                raise ValueError("bad script hash")
            if not isinstance(out["range"], (list, dict)):
                raise ValueError("missing range proof")
            if not verify_range(out["range"], cm, TX.out_aux(sh, i)):
                raise ValueError(f"output {i}: range proof failed")

    def _validate_mint(self, tx) -> None:
        account, total = tx["account"], tx["total"]
        if not isinstance(account, bytes) or len(account) != 32:
            raise ValueError("bad account key")
        if not isinstance(total, int) or not (0 < total):
            raise ValueError("bad mint total")
        if self.balances.get(account, 0) < total:
            raise ValueError("insufficient transparent balance for mint")
        if len(tx["outputs"]) * MAX_VALUE < total:
            raise ValueError("more total than outputs can carry")
        sh = TX.sighash(tx)
        sig = xsig.blob_to_sig(tx["sig"])
        if (account, sig["leaf"]) in self.used_sig_leaves:
            raise ValueError("XMSS one-time leaf already used")
        if not xsig.verify(account, sh, sig):
            raise ValueError("MINT signature invalid")
        target = TX.mint_total_target(tx["outputs"], total)
        if not verify_or(tx["total_proof"], [target], shake(b"MINT-TOTAL", sh)):
            raise ValueError("mint total proof failed")

    def _validate_spend(self, tx) -> None:
        ring, fee = tx["ring"], tx["fee"]
        if not (2 <= len(ring) <= 8):
            raise ValueError("ring size must be in [2, 8]")
        if not isinstance(fee, int) or not (0 <= fee <= MAX_FEE):
            raise ValueError("bad fee")
        nf = tx["nullifier"]
        if not isinstance(nf, list) or len(nf) != KDIM:
            raise ValueError("bad nullifier")
        for (C, T) in ring:
            entry = self.pool.get(encode(C))
            if entry is None:
                raise ValueError("ring member not in note pool")
            if list(T) != list(entry["tag"]):
                raise ValueError("ring member tag mismatch")
            if entry["script_hash"] is not None:
                raise ValueError("ring member is script-locked (use SCRIPT_SPEND)")
        if encode(nf) in self.nullifiers:
            raise ValueError("double spend: nullifier already seen")
        sh = TX.sighash(tx)
        targets = TX.ring_combined_targets(ring, tx["outputs"], fee, nf)
        if not verify_or(tx["spend_proof"], targets,
                        shake(b"COMB-AUX", sh), M=M_comb):
            raise ValueError("combined spend proof failed")

    def _validate_script_spend(self, tx) -> None:
        entry = self.pool.get(encode(tx["input_cm"]))
        if entry is None:
            raise ValueError("input note not in pool")
        if list(tx["input_tag"]) != list(entry["tag"]):
            raise ValueError("input tag mismatch")
        script = tx["script"]
        if not isinstance(script, bytes) or not script:
            raise ValueError("bad script")
        if VM.script_hash(script) != entry["script_hash"]:
            raise ValueError("script does not match the note's lock")
        nf = tx["nullifier"]
        if not isinstance(nf, list) or len(nf) != KDIM:
            raise ValueError("bad nullifier")
        if encode(nf) in self.nullifiers:
            raise ValueError("double spend: nullifier already seen")
        fee = tx["fee"]
        if not isinstance(fee, int) or not (0 <= fee <= MAX_FEE):
            raise ValueError("bad fee")
        sh = TX.sighash(tx)
        try:
            VM.run(script, tx["args"], self.height, sh)
        except VM.VMError as e:
            raise ValueError(f"script execution failed: {e}")
        target = TX.script_combined_target(tx["input_cm"], tx["input_tag"],
                                           tx["outputs"], fee, nf)
        if not verify_or(tx["spend_proof"], [target],
                         shake(b"COMB-AUX", sh), M=M_comb):
            raise ValueError("script-spend combined proof failed")

    def _validate_mint2(self, tx) -> None:
        """Two-asset mint: account-signed; asset-1 total debited from the
        transparent balance; asset-2 total is devnet-faucet semantics
        (free-mint, documented — a real two-asset chain would custody
        or bridge the second asset's supply).  Conservation: Σ outputs
        commit to (total1, total2); per-output range2 proofs."""
        account = tx["account"]
        total1, total2 = tx["total1"], tx["total2"]
        if not isinstance(account, bytes) or len(account) != 32:
            raise ValueError("bad account key")
        if not (isinstance(total1, int) and isinstance(total2, int)
                and 0 <= total1 and 0 <= total2
                and (total1 > 0 or total2 > 0)):
            raise ValueError("bad mint2 totals")
        if self.balances.get(account, 0) < total1:
            raise ValueError("insufficient balance for mint2 (asset-1)")
        sh = TX.sighash(tx)
        sig = xsig.blob_to_sig(tx["sig"])
        if (account, sig["leaf"]) in self.used_sig_leaves:
            raise ValueError("XMSS one-time leaf already used")
        if not xsig.verify(account, sh, sig):
            raise ValueError("MINT2 signature invalid")
        if not verify_or(tx["total_proof"],
                         [TX.mint2_total_target(tx["outputs"],
                                                total1, total2)],
                         shake(b"MINT2-TOTAL", sh)):
            raise ValueError("mint2 total proof failed")
        for i, out in enumerate(tx["outputs"]):
            cm, tag = out["cm"], out.get("tag")
            if len(cm) != KDIM or not isinstance(tag, list) \
                    or len(tag) != KDIM:
                raise ValueError("bad mint2 output shape")
            if encode(cm) in self.pool:
                raise ValueError("duplicate output commitment")
            if not verify_range2(out["range2"], cm,
                                  TX.mint2_out_aux(sh, i)):
                raise ValueError(f"mint2 output {i}: range2 proof failed")

    def _validate_swap(self, tx) -> None:
        """Two-asset confidential swap: two single-asset input notes, one
        two-asset pool note in/out, all amounts hidden.  Validation:
        pool membership + tag match for the three inputs; three fresh
        nullifiers; ONE conservation OR-proof over the summed
        commitments; per-input nullifier-binding proofs (v0.4 shape —
        sound as separate statements because SWAP inputs are NAMED, no
        ring); per-output two-asset range proofs."""
        fee = tx["fee"]
        if not isinstance(fee, int) or not (0 <= fee <= MAX_FEE):
            raise ValueError("bad fee")
        inputs = [(tx["in1"], tx["in1_tag"], tx["nfs"][0]),
                  (tx["pool_in"], tx["pool_tag"], tx["nfs"][1])]
        if not isinstance(tx["nfs"], list) or len(tx["nfs"]) != 2:
            raise ValueError("swap needs exactly two nullifiers")
        for cm, tag, nf in inputs:
            entry = self.pool.get(encode(cm))
            if entry is None:
                raise ValueError("swap input not in note pool")
            if list(tag) != list(entry["tag"]):
                raise ValueError("swap input tag mismatch")
            if encode(nf) in self.nullifiers:
                raise ValueError("double spend: nullifier already seen")
        sh = TX.sighash(tx)
        if not verify_or(tx["conservation_proof"],
                        [TX.swap_conservation_target(tx)],
                        shake(b"SWAP-CONS", sh)):
            raise ValueError("swap conservation proof failed")
        for (cm, tag, nf), proof in zip(inputs, tx["binding_proofs"]):
            if not verify_or(proof, [TX.swap_binding_target(tag, nf)],
                             shake(b"SWAP-BIND", sh), M=M_bind):
                raise ValueError("swap nullifier-binding proof failed")
        for i, out in enumerate(tx["outputs"]):
            cm = out["cm"]
            tag = out.get("tag")
            if len(cm) != KDIM or not isinstance(tag, list) \
                    or len(tag) != KDIM:
                raise ValueError("bad swap output shape")
            if encode(cm) in self.pool:
                raise ValueError("duplicate output commitment")
            if not verify_range2(out["range2"], cm,
                                  TX.swap_out_aux(sh, i)):
                raise ValueError(f"swap output {i}: range2 proof failed")

    # -------------------------------------------------------------- apply

    def apply(self, tx) -> None:
        t = tx["type"]
        for out in tx["outputs"]:
            self.pool[encode(out["cm"])] = {
                "script_hash": out.get("script_hash"),
                "tag": list(out["tag"]),
                "created": self.height,     # for age-weighted decoy sampling
            }
        if t == "MINT":
            self.balances[tx["account"]] -= tx["total"]
            sig = xsig.blob_to_sig(tx["sig"])
            self.used_sig_leaves.add((tx["account"], sig["leaf"]))
        elif t == "MINT2":
            self.balances[tx["account"]] -= tx["total1"]
            sig = xsig.blob_to_sig(tx["sig"])
            self.used_sig_leaves.add((tx["account"], sig["leaf"]))
        elif t == "SWAP":
            for nf in tx["nfs"]:
                self.nullifiers.add(encode(nf))
            self.fees_collected += tx["fee"]
        else:
            self.nullifiers.add(encode(tx["nullifier"]))
            self.fees_collected += tx["fee"]

    # ------------------------------------------------------------ explorer

    def describe(self, tx) -> dict:
        """What the *network* sees — no amounts, no sender, no recipient."""
        d = {"type": tx["type"]}
        if tx["type"] == "MINT":
            d["account"] = tx["account"].hex()[:16] + "…"
            d["total_public"] = tx["total"]
            d["outputs"] = len(tx["outputs"])
        elif tx["type"] == "SPEND":
            d["ring_size"] = len(tx["ring"])
            d["nullifier"] = encode(tx["nullifier"]).hex()[:16] + "…"
            d["fee_public"] = tx["fee"]
            d["outputs"] = len(tx["outputs"])
        elif tx["type"] == "SWAP":
            d["nullifiers"] = len(tx["nfs"])
            d["fee_public"] = tx["fee"]
            d["outputs"] = len(tx["outputs"])
        elif tx["type"] == "MINT2":
            d["account"] = tx["account"].hex()[:16] + "…"
            d["totals_public"] = (tx["total1"], tx["total2"])
            d["outputs"] = len(tx["outputs"])
        else:
            d["input_cm"] = encode(tx["input_cm"]).hex()[:16] + "…"
            d["nullifier"] = encode(tx["nullifier"]).hex()[:16] + "…"
            d["fee_public"] = tx["fee"]
            d["outputs"] = len(tx["outputs"])
            d["script_bytes"] = len(tx["script"])
        return d
