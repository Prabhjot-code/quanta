# SECURITY.md

## Status

**This is an educational research prototype. It is not production
software, has had no security audit, and must not be used to secure
anything of value.** Toy cryptographic parameters throughout (see
DESIGN.md §9, §21, §9b). This policy exists so expectations are explicit.

## Supported versions

| Version | Supported |
|---|---|
| 0.9.x (this repo) | best-effort fixes |
| anything earlier | unsupported |

## Reporting a finding

1. **Reproduce it.** Every finding worth reporting comes with a failing
   test or a command whose output demonstrates it. The project's standard
   for fixes is: *the fix lands together with the test that would have
   caught it* (see the honest-log entries in DESIGN.md — the KEM
   key-collision, the `_ct_exceeds` residue bug, the challenge-gossip
   gap were all found-and-fixed this way).
2. **Open an issue or PR** in this repository describing:
   - module + function,
   - the exact attack or incorrectness (adversary model!),
   - the reproduction command,
   - expected vs actual.
3. **Classify honestly.** "Parameters are small" is a documented design
   decision, not a finding (§9.1). Structural breakage — soundness
   errors, linkability beyond documented leaks, spend-without-witness,
   exit-game races, VM escapes — is what matters.

## Scope of threat model (for framing findings)

- Quantum adversary (Shor/Grover) — the whole point of the design.
- Classical network adversary — the `net.py` simulation models drops,
  partitions, and rogue broadcasters; it does NOT model an adaptive
  adversary, and anonymity claims under adversarial observation are
  explicitly not made (§24).
- Operator trust: trusted-operator mode; the exit hatch and audit log
  bound the damage — findings that *evade* those bounds are highest
  priority.
- Side channels: the triaged secret-touching set (quanta/ct_audit.py);
  Python-level timing is documented as unfixable-in-medium (§9.7).

## Non-goals

No bounties, no embargo guarantees, no SLAs — a prototype repo. If the
project ever moves toward a production network, this file must be
replaced by a real disclosure policy before mainnet gate #5.
