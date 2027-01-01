"""A small stack-based smart-contract VM over script-locked notes.

Scripts are Bitcoin-Script-style predicates (P2SH-like): a note commits to
H(script); redeeming it runs the script against a witness argument stack,
with block height and the transaction sighash available as context.  This
gives hashlocks (HTLC building block), timelocks, N-of-N multisig and
arithmetic/comparison predicates — while the note's *value* stays confidential
(lattice commitment + range proof) and the spender stays off the signature
layer entirely (authorization is the proof-of-ownership sigma protocol).

Opcodes are a mix of Bitcoin's byte values and custom ones.  Execution
succeeds iff no operation fails and the final stack is empty or its top is
truthy.  Conditional flow: IF/ELSE/ENDIF with nesting.
"""
from __future__ import annotations

from .hashing import shake
from . import sig as xsig

OP_PUSH = 0x01
OP_DUP = 0x76
OP_DROP = 0x75
OP_SWAP = 0x07
OP_ADD = 0x93
OP_SUB = 0x94
OP_MUL = 0x95
OP_SHAKE = 0xA8
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_VERIFY = 0x69
OP_GTE = 0xA0
OP_HEIGHT = 0xB0
OP_CHECKSIG = 0xAC
OP_IF = 0x63
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_NOP = 0x61
OP_RETURN = 0x6A

OP_NAMES = {
    OP_PUSH: "PUSH", OP_DUP: "DUP", OP_DROP: "DROP", OP_SWAP: "SWAP",
    OP_ADD: "ADD", OP_SUB: "SUB", OP_MUL: "MUL", OP_SHAKE: "SHAKE",
    OP_EQUAL: "EQUAL", OP_EQUALVERIFY: "EQUALVERIFY", OP_VERIFY: "VERIFY",
    OP_GTE: "GTE", OP_HEIGHT: "HEIGHT", OP_CHECKSIG: "CHECKSIG",
    OP_IF: "IF", OP_ELSE: "ELSE", OP_ENDIF: "ENDIF", OP_NOP: "NOP",
    OP_RETURN: "RETURN",
}

MAX_ITEM = 8192
MAX_OPS = 1000
MAX_STACK = 128


def push(data: bytes) -> bytes:
    if len(data) > MAX_ITEM:
        raise ValueError("push item too large")
    return bytes([OP_PUSH]) + len(data).to_bytes(2, "little") + data


def op(code: int) -> bytes:
    return bytes([code])


def script_hash(script: bytes) -> bytes:
    return shake(b"SCRIPT-HASH", script, outlen=32)


def vm_hash(data: bytes) -> bytes:
    """The hash function exposed to scripts via OP_SHAKE."""
    return shake(b"VM-SHAKE", data, outlen=32)


def _truthy(b: bytes) -> bool:
    return any(b)


def _u64(b: bytes) -> int:
    return int.from_bytes(b[-8:], "little")


def _to_u64(x: int) -> bytes:
    return (x & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")


def _parse(script: bytes):
    program = []
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if op == OP_PUSH:
            if i + 2 > n:
                raise ValueError("truncated push")
            ln = int.from_bytes(script[i : i + 2], "little")
            i += 2
            if ln > MAX_ITEM or i + ln > n:
                raise ValueError("bad push length")
            program.append((OP_PUSH, script[i : i + ln]))
            i += ln
        elif op in OP_NAMES:
            program.append((op, None))
        else:
            raise ValueError(f"unknown opcode 0x{op:02x}")
    return program


class VMError(Exception):
    pass


def run(script: bytes, args, ctx_height: int, ctx_sighash: bytes) -> None:
    """Execute the script; raises VMError on failure."""
    program = _parse(script)
    if len(program) > MAX_OPS:
        raise VMError("script too long")
    stack = [bytes(a) for a in args]
    if len(stack) > MAX_STACK:
        raise VMError("too many arguments")
    active = [True]

    def need(k=1):
        if len(stack) < k:
            raise VMError("stack underflow")

    for step, (opcode, arg) in enumerate(program):
        if step > MAX_OPS:
            raise VMError("step limit")
        if opcode == OP_IF:
            if active[-1]:
                need()
                active.append(_truthy(stack.pop()))
            else:
                active.append(False)
        elif opcode == OP_ELSE:
            if len(active) < 2:
                raise VMError("ELSE without IF")
            active[-1] = active[-2] and not active[-1]
        elif opcode == OP_ENDIF:
            if len(active) < 2:
                raise VMError("ENDIF without IF")
            active.pop()
        elif not active[-1]:
            continue
        elif opcode == OP_PUSH:
            if len(stack) >= MAX_STACK:
                raise VMError("stack overflow")
            stack.append(arg)
        elif opcode == OP_DUP:
            need()
            stack.append(stack[-1])
        elif opcode == OP_DROP:
            need()
            stack.pop()
        elif opcode == OP_SWAP:
            need(2)
            stack[-1], stack[-2] = stack[-2], stack[-1]
        elif opcode == OP_ADD:
            need(2)
            b, a = stack.pop(), stack.pop()
            stack.append(_to_u64(_u64(a) + _u64(b)))
        elif opcode == OP_SUB:
            need(2)
            b, a = stack.pop(), stack.pop()
            stack.append(_to_u64(_u64(a) - _u64(b)))
        elif opcode == OP_MUL:
            need(2)
            b, a = stack.pop(), stack.pop()
            stack.append(_to_u64(_u64(a) * _u64(b)))
        elif opcode == OP_SHAKE:
            need()
            stack.append(vm_hash(stack.pop()))
        elif opcode == OP_EQUAL:
            need(2)
            b, a = stack.pop(), stack.pop()
            stack.append(b"\x01" if a == b else b"\x00")
        elif opcode == OP_EQUALVERIFY:
            need(2)
            b, a = stack.pop(), stack.pop()
            if a != b:
                raise VMError("EQUALVERIFY failed")
        elif opcode == OP_VERIFY:
            need()
            if not _truthy(stack.pop()):
                raise VMError("VERIFY failed")
        elif opcode == OP_GTE:
            need(2)
            b, a = stack.pop(), stack.pop()
            stack.append(b"\x01" if _u64(a) >= _u64(b) else b"\x00")
        elif opcode == OP_HEIGHT:
            stack.append(ctx_height.to_bytes(8, "little"))
        elif opcode == OP_CHECKSIG:
            need(2)
            pk = stack.pop()
            sig_blob = stack.pop()
            if not xsig.verify_sig_blob(pk, ctx_sighash, sig_blob):
                raise VMError("CHECKSIG failed")
            stack.append(b"\x01")
        elif opcode == OP_NOP:
            pass
        elif opcode == OP_RETURN:
            raise VMError("RETURN")
        else:
            raise VMError(f"unknown opcode 0x{opcode:02x}")

    if len(active) != 1:
        raise VMError("unbalanced IF")
    if stack and not _truthy(stack[-1]):
        raise VMError("final stack top not truthy")
