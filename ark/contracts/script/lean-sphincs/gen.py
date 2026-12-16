#!/usr/bin/env python3
"""Writes src/vendor/lean-sphincs/LeanSphincs.sol, the on-chain verifier of leanSPHINCS at 160 bits.

The specification is `verify` of the Rust crate `lean_sphincs` (vendor/leanVM/crates/lean_sphincs, leanVM
bindings-v0.24.0): every Keccak-256 call it makes, in its order, with the same inputs. The contract adds only what its
ABI needs: a signature of any length but SIG_SIZE, and a word whose bytes past its value are not zero, are rejected.

Usage: python3 script/lean-sphincs/gen.py [out-file]

The design, kept from the 143-bit verifier this replaces:
- Pure assembly over a fixed memory layout from 0, no allocation, ending in `return`.
- Every tweakable hash `Th(P, A, x)` is one `keccak256` over memory that holds `P | A | x` in place: `P` at 0x00, the
  22-byte address right after it, the values after that. The address is written as the low 22 bytes of one word whose
  high 10 bytes are the last 10 bytes of `P`, so one `mstore` changes the address and leaves `P` whole.
- `T_k` (the FORS key) and the one-time public key are hashed from a second buffer at 0x60 that holds `P`, an address
  and the values, each value stored there as it is computed.
- Loops are unrolled; a chain's steps are straight-line code entered by its digit.
"""

import os
import sys

# The parameters, as `lean_sphincs` defines them (src/lib.rs, src/hash.rs).
N = 20  # hash value bytes
ADRS_LEN = 22
COUNTER_LEN = 4
W = 4  # bits of a digit
CHAIN_LEN = 1 << W  # positions of a chain
V = 40  # chains
TARGET_SUM = 375
LAYER_HEIGHTS = [5, 5, 20]  # bottom first
FORS_TREES = 17
FORS_HEIGHT = 10
MD_BYTES = (FORS_TREES * FORS_HEIGHT + 7) // 8
CONTEXT = b"leanSPHINCS:160-v1"
FRAME = bytes([0, len(CONTEXT)]) + CONTEXT
MESSAGE_LEN = 40

# Address types (keccak256 crate and src/hash.rs).
ADRS_CHAIN, ADRS_WOTS_PK, ADRS_TREE, ADRS_FORS_TREE, ADRS_FORS_ROOTS, ADRS_ENCODING = 0, 1, 2, 3, 4, 7

H = sum(LAYER_HEIGHTS)
FORS_OPENING = N + FORS_HEIGHT * N


def layer_sig_size(height):
    return COUNTER_LEN + V * N + height * N


SIG_SIZE = N + FORS_TREES * FORS_OPENING + sum(layer_sig_size(h) for h in LAYER_HEIGHTS)

assert SIG_SIZE == 6772 and MD_BYTES == 22 and H == 30
assert W * V == 8 * N and len(FRAME) == 20 and MESSAGE_LEN - 32 == 8
assert LAYER_HEIGHTS[0] <= 8 and H - LAYER_HEIGHTS[0] <= 32

# Memory.
PL = N + ADRS_LEN  # where the values start, after P and the address
ADDR_WORD = PL - 32  # the word whose low 22 bytes are the address
WORD2_LOW = PL - 5  # the low byte of the address's word2 (a chain's index)
WORD3_LOW = PL - 1  # the low byte of the address's word3 (a chain step's position)
F_LEN = PL + N  # Th of one value
H_LEN = PL + 2 * N  # Th of two values
B = 0x60  # the second buffer: T_k of the FORS roots, then of a one-time key's chain ends
assert B >= PL + N + 32  # a node stored at PL + N clobbers 32 bytes from there
B_ADDR_WORD = B + ADDR_WORD
B_VALUES = B + PL
FORS_PK_LEN = PL + FORS_TREES * N
WOTS_PK_LEN = PL + V * N
ENC_LEN = PL + N + COUNTER_LEN
PAIR_SUM = PL + (PL + N)  # a node at one of PL and PL + N, its sibling at the other

# Address fields within the address word, the 22 low bytes, big endian:
# layer (1) | tree (8) | type (1) | keypair (4) | word2 (4) | word3 (4).
SH_WORD2, SH_KEYPAIR, SH_TYPE, SH_TREE, SH_LAYER, SH_TAIL = 32, 64, 96, 104, 168, 176

MASK_N = ((1 << (8 * N)) - 1) << (256 - 8 * N)


def h(x):
    return hex(x)


def word(bs):
    """A word holding `bs` left-aligned."""
    assert len(bs) <= 32
    return "0x" + (bs + bytes(32 - len(bs))).hex()


RETURN_FALSE = "mstore(0, 0) return(0, 32)"
SELECT = h((PL << 248) | ((PL + N) << 240))


def fold_level(first, prev_expr, sib_at, shift_var, next_z, base_var):
    """One level of a path: the current node to one side, its sibling from calldata to the other, the next node's
    address. `prev_expr` is the current node; `shift_var` the index, halved here."""
    return [
        "{",
        f"    let b := byte(and({shift_var}, 1), {SELECT})",
        f"    mstore(b, {prev_expr})",
        f"    calldatacopy(sub({h(PAIR_SUM)}, b), {sib_at}, {N})",
        f"    {shift_var} := shr(1, {shift_var})",
        f"    mstore({h(ADDR_WORD)}, or(or({base_var}, {h(next_z << SH_WORD2)}), {shift_var}))",
        "}",
    ]


def gen_fors():
    out = [
        f"/// The root of FORS tree `t >> {FORS_HEIGHT}` from the secret and path at `p`: `t` is the tree's index",
        f"/// times 2^{FORS_HEIGHT} plus the leaf's, `base` the FORS_TREE address of the instance.",
        "function fors(t, base, p) -> r {",
        f"    mstore({h(PL)}, calldataload(p))",
        f"    mstore({h(ADDR_WORD)}, or(base, t))",
    ]
    for z in range(FORS_HEIGHT):
        prev = f"keccak256(0, {h(F_LEN)})" if z == 0 else f"keccak256(0, {h(H_LEN)})"
        out += ["    " + s for s in fold_level(z == 0, prev, f"add(p, {N * (z + 1)})", "t", z + 1, "base")]
    out += [f"    r := keccak256(0, {h(H_LEN)})", "}"]
    return out


def gen_chain():
    """`chain(d, v)`: from position x, the top 4 bits of `d`, the steps of the chain whose index is set in the
    address, to its end."""

    def body(x):
        lines = []
        if x == CHAIN_LEN - 1:
            lines.append("r := v")
        for j in range(x, CHAIN_LEN - 1):
            target = "r" if j == CHAIN_LEN - 2 else "v"
            lines.append(
                f"mstore({h(WORD3_LOW)}, {h(j << 248)}) mstore({h(PL)}, v) {target} := keccak256(0, {h(F_LEN)})"
            )
        lines.append("leave")
        return lines

    def tree(lo, hi):
        if lo == hi:
            return body(lo)
        mid = (lo + hi + 1) // 2
        inner = tree(lo, mid - 1)
        return [f"if lt(d, {h(mid << 252)}) {{"] + ["    " + s for s in inner] + ["}"] + tree(mid, hi)

    out = [
        "/// The end of a chain from the value `v` at position x, the top 4 bits of `d`: steps x to 14, the chain's",
        "/// index already in the address.",
        "function chain(d, v) -> r {",
    ]
    out += ["    " + s for s in tree(0, CHAIN_LEN - 1)]
    out.append("}")
    return out


def gen_wots():
    nib = int("0f" * N, 16)
    lane = int("00ff" * (N // 2), 16)
    ones = int("0001" * (N // 2), 16)
    top_lane = 16 * (N // 2 - 1)
    out = [
        "/// The one-time public key (the Merkle leaf) that the WOTS+C signature at `p` (counter, then chain values)",
        "/// recovers for `M`, under the key whose address is `base`. Returns false from the call if the digits of",
        f"/// the encoding do not sum to {TARGET_SUM}.",
        "function wots(M, p, base) -> r {",
        f"    mstore({h(ADDR_WORD)}, or(base, {h(ADRS_ENCODING << SH_TYPE)}))",
        f"    mstore({h(PL)}, M)",
        f"    calldatacopy({h(PL + N)}, p, {COUNTER_LEN})",
        f"    let digits := keccak256(0, {h(ENC_LEN)})",
        f"    mstore({h(B_ADDR_WORD)}, or(base, {h(ADRS_WOTS_PK << SH_TYPE)}))",
        f"    mstore({h(ADDR_WORD)}, base)",
        "    {",
        f"        // the sum of the {V} digits: nibbles to bytes, bytes to 16-bit lanes, the lanes summed into the top one",
        f"        let d := shr({256 - 8 * N}, digits)",
        f"        d := add(and(d, {h(nib)}), and(shr(4, d), {h(nib)}))",
        f"        d := add(and(d, {h(lane)}), and(shr(8, d), {h(lane)}))",
        f"        if iszero(eq(and(shr({top_lane}, mul(d, {h(ones)})), 0xffff), {TARGET_SUM})) {{ {RETURN_FALSE} }}",
        "    }",
    ]
    for i in range(V):
        out += [
            "    {",
            f"        mstore({h(WORD2_LOW)}, {h(i << 248)})",
            f"        mstore({h(B_VALUES + N * i)}, chain({'digits' if i == 0 else f'shl({W * i}, digits)'}, "
            f"calldataload(add(p, {COUNTER_LEN + N * i}))))",
            "    }",
        ]
    out += [f"    r := keccak256({h(B)}, {WOTS_PK_LEN})", "}"]
    return out


def gen_path(height):
    out = [
        f"/// The root of a tree of height {height} from leaf `e`, whose node is `leaf`, and the path at `p`; `base` is",
        "/// the tree's TREE address.",
        f"function path{height}(leaf, e, p, base) -> r {{",
    ]
    for z in range(height):
        prev = "leaf" if z == 0 else f"keccak256(0, {h(H_LEN)})"
        out += ["    " + s for s in fold_level(z == 0, prev, f"add(p, {N * z})", "e", z + 1, "base")]
    out += [f"    r := keccak256(0, {h(H_LEN)})", "}"]
    return out


def gen_main():
    fors_at = N
    layer_at = []
    at = N + FORS_TREES * FORS_OPENING
    for height in LAYER_HEIGHTS:
        layer_at.append(at)
        at += layer_sig_size(height)
    assert at == SIG_SIZE
    pad_p = 256 - 8 * (32 - N)  # shl that keeps the bytes past P
    pad_m1 = 256 - 8 * (32 - (MESSAGE_LEN - 32))
    d_tree = 256 - 8 * (MD_BYTES + 4)
    d_leaf = 256 - 8 * (MD_BYTES + 5)
    h0 = LAYER_HEIGHTS[0]
    M_AT = 3 * N + len(FRAME)  # R | P | root | FRAME, then M
    assert M_AT + MESSAGE_LEN == 120
    out = [
        f"if iszero(eq(sig.length, {SIG_SIZE})) {{ {RETURN_FALSE} }}",
        "// the bytes past each value must be zero",
        f"if or(or(shl({pad_p}, P), shl({pad_p}, root)), shl({pad_m1}, m1)) {{ {RETURN_FALSE} }}",
        "let p := sig.offset",
        "// H_msg = Keccak-256(R | P | root | FRAME | M), FRAME = 0 | len | context, M = m0 | m1's first "
        f"{MESSAGE_LEN - 32} bytes",
        "mstore(0x00, calldataload(p))",
        f"mstore({h(N)}, P)",
        f"mstore({h(2 * N)}, root)",
        f"mstore({h(3 * N)}, {word(FRAME)})",
        f"mstore({h(M_AT)}, m0)",
        f"mstore({h(M_AT + 32)}, m1)",
        f"let d0 := keccak256(0, {M_AT + MESSAGE_LEN})",
        "// the index: the tree, bytes "
        f"{MD_BYTES} to {MD_BYTES + 3} cut to {H - h0} bits, then the leaf, the low {h0} bits of byte {MD_BYTES + 4}",
        f"let idx := or(shl({h0}, and(shr({d_tree}, d0), {h((1 << (H - h0)) - 1)})), "
        f"and(shr({d_leaf}, d0), {h((1 << h0) - 1)}))",
        "mstore(0x00, P)",
        "// the last 10 bytes of P, above every address",
        f"let tail := shl({SH_TAIL}, shr({256 - 8 * N}, P))",
    ]
    # the keys of the layers
    shift = 0
    for layer, height in enumerate(LAYER_HEIGHTS):
        tree_expr = f"shr({shift + height}, idx)"
        out.append(f"let leaf{layer} := and(shr({shift}, idx), {h((1 << height) - 1)})")
        layer_word = f"or(tail, {h(layer << SH_LAYER)})" if layer else "tail"
        if shift + height >= H:
            out.append(f"let lay{layer} := {layer_word}")
        else:
            out.append(f"let lay{layer} := or({layer_word}, shl({SH_TREE}, {tree_expr}))")
        shift += height
    out += [
        "// FORS, under the bottom one-time key",
        f"mstore({h(B)}, P)",
        f"mstore({h(B_ADDR_WORD)}, or(lay0, or({h(ADRS_FORS_ROOTS << SH_TYPE)}, shl({SH_KEYPAIR}, leaf0))))",
        f"let base := or(lay0, or({h(ADRS_FORS_TREE << SH_TYPE)}, shl({SH_KEYPAIR}, leaf0)))",
    ]
    for c in range(FORS_TREES):
        sh = 256 - FORS_HEIGHT * (c + 1)
        out.append(
            f"mstore({h(B_VALUES + N * c)}, fors(or({h(c << FORS_HEIGHT)}, and(shr({sh}, d0), "
            f"{h((1 << FORS_HEIGHT) - 1)})), base, add(p, {fors_at + FORS_OPENING * c})))"
        )
    out.append(f"let m := keccak256({h(B)}, {FORS_PK_LEN})")
    for layer, height in enumerate(LAYER_HEIGHTS):
        at = layer_at[layer]
        out += [
            f"// layer {layer}: the one-time signature at {at}, the path at {at + COUNTER_LEN + V * N}",
            f"m := wots(m, add(p, {at}), or(lay{layer}, shl({SH_KEYPAIR}, leaf{layer})))",
            f"m := path{height}(m, leaf{layer}, add(p, {at + COUNTER_LEN + V * N}), "
            f"or(lay{layer}, {h(ADRS_TREE << SH_TYPE)}))",
        ]
    out += [
        f"mstore(0, eq(and(m, {h(MASK_N)}), root))",
        "return(0, 32)",
    ]
    return out


def generate():
    params = (
        f"160 bits (hash values of {N} bytes), layers of heights "
        f"{' + '.join(map(str, LAYER_HEIGHTS))} (bottom first), FORS {FORS_TREES}x{FORS_HEIGHT}; WOTS+C {V} chains of "
        f"length {CHAIN_LEN}, target sum {TARGET_SUM}; context \"{CONTEXT.decode()}\"."
    )
    body = []
    body += [
        f"// Memory: P at 0x00, the address at {h(N)}, the values from {h(PL)}. An address is the {ADRS_LEN} low bytes of",
        f"// a word written at {h(ADDR_WORD)}, whose {32 - ADRS_LEN} high bytes are the last {32 - ADRS_LEN} bytes of P."
        f" {h(B)}: the",
        "// input of the FORS key, then of each one-time public key, laid out the same way. The block uses memory from",
        "// 0 without allocating, free-memory pointer included, and always ends in `return`: not to be inlined.",
        "",
    ]
    funcs = [gen_fors(), gen_chain(), gen_wots()] + [gen_path(height) for height in sorted(set(LAYER_HEIGHTS))]
    for f in funcs:
        body += f + [""]
    body += gen_main()
    lines = [
        "// SPDX-License-Identifier: MIT OR Apache-2.0",
        f"// Generated by script/lean-sphincs/gen.py. leanSPHINCS at {params}",
        "pragma solidity 0.8.39;",
        "",
        f"/// Verifies a {SIG_SIZE}-byte leanSPHINCS signature as `lean_sphincs::verify` (leanVM bindings-v0.24.0) does.",
        f"/// `P` and `root` are the halves of the public key, {N} bytes each, at the start of their words: the "
        f"{32 - N} bytes",
        "/// after them must be zero, or the signature is rejected. The message is 40 bytes: `m0` its bytes 0 to 31, "
        "`m1`",
        f"/// its bytes 32 to 39 at the start of their word, whose {64 - MESSAGE_LEN} low bytes must be zero, or the "
        "signature is",
        "/// rejected.",
        "contract LeanSphincs {",
        "    function verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) external pure "
        "returns (bool) {",
        "        assembly {",
    ]
    lines += [("            " + s) if s else "" for s in body]
    lines += ["        }", "    }", "}", ""]
    return "\n".join(lines)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    default = os.path.join(here, "..", "..", "src", "vendor", "lean-sphincs", "LeanSphincs.sol")
    out = sys.argv[1] if len(sys.argv) > 1 else default
    with open(out, "w") as f:
        f.write(generate())


if __name__ == "__main__":
    main()
