# The transcript's chain as a guest hashes it: the seed, one step at each count of waiting scalars, and a grind's
# step. `crates/tree/tests/chain.rs` proves it on digests Keccak-256 gave of the same bytes, so the byte layout of a
# step is the one a `KECCAK` instruction reads. A scalar is its two cells, its low limbs and then its top limb and
# tag (upstream's `fs_pack`); a step of four scalars is two blocks, the first ending in the count as a whole lane
# (upstream's `fs_perm`).
from snark_lib import *

Y = 18446744073709551616
Y2 = 340282366920938463463374607431768211456
# Lane 16 of a one-block step of three scalars: the count 3, the padding's first byte at bit 32, its last at bit 63.
LANE16_K3 = 9223372041149743107


@inline
def pack(rate, k: Const, x, tag):
    # Lanes 4k..4k+4: x's three limbs, then the tag.
    limbs = StackBuf(3)
    hint_limbs(limbs, x)
    assert_in_k(limbs[0], limbs[1])
    assert_in_k(limbs[2], tag)
    rate[2 * k] = limbs[0] + Y * limbs[1]
    rate[2 * k + 1] = limbs[2] + Y * tag
    assert x == rate[2 * k] + Y2 * limbs[2]
    return


@inline
def lane16(lane: Const):
    # A state operand whose cell 8 holds `lane` as lane 16 and whose capacity cells are zero.
    cap = StackBuf(13)
    cap[8] = lane
    for c in unroll(9, 13):
        cap[c] = 0
    return cap


def main():
    iv = StackBuf(2)
    hint_witness(iv, "iv")
    pi = StackBuf(2)
    hint_witness(pi, "pi")
    s = StackBuf(4)
    hint_witness(s, "scalars")
    nonce = hint_witness("nonce")
    rate = StackBuf(8)
    for k in unroll(0, 4):
        pack(rate, k, s[k], 1)
    grind = StackBuf(4)
    pack(grind, 0, s[0], 1)
    pack(grind, 1, nonce, 4)
    # Every digest is given and asserted: a statement whose output is already written checks it.
    want = StackBuf(14)
    hint_witness(want, "want")
    keccak(iv, pi, want[0:2], tail=[255, 0, 0, 0], len=68)
    keccak(want[0:2], [0, 0], want[2:4], len=36)
    keccak(want[2:4], rate[0:2], want[4:6], tail=[1, 0, 0, 0], len=68)
    keccak(want[4:6], rate[0:2], want[6:8], tail=[rate[2], rate[3], 2, 0], len=100)
    three = StackBuf(13)
    cap3 = lane16(LANE16_K3)
    keccak(want[6:8], rate[0:2], three, tail=rate[2:6], state=cap3)
    assert three[0] == want[8]
    assert three[1] == want[9]
    first = StackBuf(13)
    cap4 = lane16(4)
    keccak(want[8:10], rate[0:2], first, tail=rate[2:6], state=cap4)
    keccak_cells([rate[6], rate[7], 4], want[10:12], state=first, len=36)
    keccak(want[10:12], grind[0:2], want[12:14], tail=[grind[2], grind[3], 2, 0], len=100)
    p = GEN ** 0
    p[1] = want[12]
    p[GEN] = want[13]
    return
