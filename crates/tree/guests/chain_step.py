# The transcript's chain as a guest hashes it: the seed, one step at each count of waiting scalars, and a grind's
# step. `crates/tree/tests/chain.rs` proves it on digests Keccak-256 gave of the same bytes, so the byte layout of a
# step is the one a `KECCAK` instruction reads.
from snark_lib import *


def main():
    iv = StackBuf(2)
    hint_witness(iv, "iv")
    pi = StackBuf(2)
    hint_witness(pi, "pi")
    s = StackBuf(4)
    hint_witness(s, "scalars")
    nonce = hint_witness("nonce")
    # Every digest is given and asserted: a statement whose output is already written checks it.
    want = StackBuf(14)
    hint_witness(want, "want")
    keccak(iv, pi, want[0:2], tail=[255, 0, 0, 0], len=68)
    keccak(want[0:2], [0, 0], want[2:4], len=36)
    keccak(want[2:4], [s[0], 1], want[4:6], len=52)
    keccak(want[4:6], s[0:2], want[6:8], tail=[257, 0, 0, 0], len=68)
    keccak(want[6:8], s[0:2], want[8:10], tail=[s[2], 65793, 0, 0], len=84)
    keccak(want[8:10], s[0:2], want[10:12], tail=[s[2], s[3], 16843009, 0], len=100)
    keccak(want[10:12], [s[0], nonce], want[12:14], tail=[1025, 0, 0, 0], len=68)
    p = GEN ** 0
    p[1] = want[12]
    p[GEN] = want[13]
    return
