"""Simulated P2P network fabric for the Quanta testnet (devnet-0).

Honest scope: this is an event-driven IN-PROCESS simulation — nodes with
inboxes, per-message latency, optional packet drops, and partitions.  No
real sockets, no TCP, no peers over the wire.  It buys the properties a
testnet needs to exercise (message ordering, delay, loss, network splits,
gossip catch-up) while staying deterministic and runnable anywhere.  A
production testnet would swap this for a real transport (libp2p/QUIC with
ML-KEM handshakes) — the message schema is the stable interface.

Determinism: delivery is seeded (SimNet(seed=…)); same seed → same drops.
"""
from __future__ import annotations

import random


class SimNet:
    def __init__(self, latency: int = 1, drop_rate: float = 0.0,
                 seed: int = 7, dandelion: bool = False,
                 stem_hops: int = 4):
        self.latency = latency
        self.drop_rate = drop_rate
        self.rng = random.Random(seed)
        self.nodes = {}              # name -> node (needs .name, .on_message)
        self.inflight = []           # (deliver_at, to, msg)
        self.partitions = None       # list[set[str]] or None (fully connected)
        self.tick = 0
        self.delivered = 0
        self.dropped = 0
        # Dandelion++ (v0.9): broadcasts travel a STEM phase (one random
        # peer per hop, the relay does not process the message) before the
        # holder FLUFFS (diffuse to all).  The first fluffer — not the
        # origin — is what observers see.  Honest sim caveat: this
        # demonstrates the MECHANISM (delivery, hop paths); anonymity
        # claims need adversarial modeling, which the sim does not do.
        self.dandelion = dandelion
        self.stem_hops = stem_hops
        self.stem_log = []            # (from, to) per stem hop
        self.fluffs = []              # nodes that fluffed, per message id

    # ------------------------------------------------------------ dandelion

    def _stem(self, frm: str, msg, hops: int):
        """Stem one hop: pass to ONE random connected peer (never the
        origin — the origin must not relay or fluff its own message)."""
        msg = dict(msg)
        msg["from"] = frm
        msg["_stem_hops"] = hops
        origin = msg.get("_origin", frm)
        peers = [n for n in self.nodes
                 if n != frm and n != origin and self.connected(frm, n)]
        if not peers:
            # nowhere left to stem (tiny/partitioned net) — fluff from here
            self._fluff(frm, msg)
            return
        to = self.rng.choice(peers)
        self.stem_log.append((frm, to))
        if self.drop_rate and self.rng.random() < self.drop_rate:
            self.dropped += 1
            return          # honest: a dropped stem packet loses the message
        self.inflight.append((self.tick + self.latency, to, msg))

    def _fluff(self, frm: str, msg):
        mid = msg.get("_msg_id", "?")
        clean = {k: v for k, v in msg.items() if not k.startswith("_")}
        clean["from"] = frm             # attribute the fluff to the fluffer
        self.fluffs.append((mid, frm))
        self._route(frm, [n for n in self.nodes if n != frm], clean)

    # ------------------------------------------------------------ membership

    def connect(self, node):
        self.nodes[node.name] = node
        node.net = self
        return node

    def connected(self, a: str, b: str) -> bool:
        if self.partitions is None:
            return True
        return any(a in g and b in g for g in self.partitions)

    def partition(self, groups):
        """Split the network: groups = list of lists of node names."""
        self.partitions = [set(g) for g in groups]

    def heal(self):
        self.partitions = None

    # ------------------------------------------------------------ transport

    def send(self, frm: str, to: str, msg):
        msg = dict(msg)
        msg["from"] = frm
        self._route(frm, [to], msg)

    def broadcast(self, frm: str, msg):
        msg = dict(msg)
        msg["from"] = frm
        msg["_msg_id"] = f"{frm}:{self.tick}:{len(self.fluffs)}"
        msg["_origin"] = frm
        if self.dandelion:
            self._stem(frm, msg, self.stem_hops)
            return
        receivers = [n for n in self.nodes if n != frm]
        self._route(frm, receivers, msg)

    def inject(self, frm: str, msg):
        """A non-node source broadcasts (e.g. a rogue operator's forged
        certificate): everyone can spam the network — that's the point."""
        msg = dict(msg)
        msg["from"] = frm
        msg["_origin"] = frm
        if self.dandelion:
            self._stem(frm, msg, self.stem_hops)
            return
        self._route(frm, list(self.nodes), msg)

    def _route(self, frm, receivers, msg):
        for to in receivers:
            if not self.connected(frm, to):
                continue                       # partitioned — never arrives
            if self.drop_rate and self.rng.random() < self.drop_rate:
                self.dropped += 1
                continue
            self.inflight.append((self.tick + self.latency, to, msg))

    # ------------------------------------------------------------ clock

    def step(self):
        self.tick += 1
        due = [m for m in self.inflight if m[0] <= self.tick]
        self.inflight = [m for m in self.inflight if m[0] > self.tick]
        for _t, to, msg in due:
            node = self.nodes.get(to)
            if node is None:
                continue
            hops = msg.get("_stem_hops")
            if hops is None:
                node.on_message(msg)
                self.delivered += 1
            elif hops > 0:
                # stem relay: forward one more hop; the relay does NOT
                # process the message (dandelion privacy semantics)
                self._stem(to, msg, hops - 1)
            else:
                # end of stem: this node fluffs (diffuse to all) and
                # processes the message itself
                self._fluff(to, msg)
                clean = {k: v for k, v in msg.items()
                         if not k.startswith("_")}
                clean["from"] = to
                node.on_message(clean)
                self.delivered += 1

    def pump(self, max_steps: int = 500) -> int:
        """Deliver everything in flight (incl. messages generated while
        delivering), bounded by max_steps."""
        steps = 0
        while self.inflight and steps < max_steps:
            self.step()
            steps += 1
        return steps

    def stats(self) -> dict:
        return {"tick": self.tick, "delivered": self.delivered,
                "dropped": self.dropped, "inflight": len(self.inflight),
                "nodes": len(self.nodes),
                "partitioned": self.partitions is not None}
