# The reference machine's hash formats, as a guest computes them: one path of the tape climbed with a runtime loop,
# one configuration hashed, and the statement of a proof published. `crates/machine/tests/guest.rs` proves it on the
# reference machine's own values.
from snark_lib import *

DEPTH = 15


# The root a leaf climbs to. `index` is the leaf's place as a power of GEN, and `sib` holds its siblings, the lowest
# first, two cells each.
def climb(leaf: StackBuf(2), index, sib):
    bits = HeapBuf(DEPTH)
    hint_decompose_bits_exponent(bits, index, DEPTH)
    node = HeapBuf(2 * DEPTH + 2)
    node[1] = leaf[0]
    node[GEN] = leaf[1]
    # square[k] is GEN ** (2 ** k), and place[k] the power of GEN the first k bits spell.
    square = HeapBuf(DEPTH + 1)
    square[1] = GEN
    place = HeapBuf(DEPTH + 1)
    place[1] = 1
    for i in mul_range(1, GEN ** DEPTH):
        b = bits[i]
        assert b * b == b
        j = i * i
        n0 = node[j]
        n1 = node[j * GEN]
        s0 = sib[j]
        s1 = sib[j * GEN]
        # With the bit set the node is the right child: the two change places.
        d0 = b * (n0 + s0)
        d1 = b * (n1 + s1)
        l0 = n0 + d0
        l1 = n1 + d1
        r0 = s0 + d0
        r1 = s1 + d1
        keccak([l0, l1], [r0, r1], node[j * GEN ** 2:j * GEN ** 2 + 2])
        p = square[i]
        square[i * GEN] = p * p
        place[i * GEN] = place[i] * (1 + b * (p + 1))
    # The bits are the index's: they spell its power of GEN.
    assert place[GEN ** DEPTH] == index
    root = StackBuf(2)
    root[0] = node[GEN ** (2 * DEPTH)]
    root[1] = node[GEN ** (2 * DEPTH + 1)]
    return root


def main():
    leaf = StackBuf(2)
    hint_witness(leaf, "leaf")
    index = hint_witness("index")
    sib = HeapBuf(2 * DEPTH)
    hint_witness(sib[0:2 * DEPTH], "path")
    root = climb(leaf, index, sib)

    # A configuration: eight words. Its first is the tape's root, the one the leaf climbed to.
    cfg = StackBuf(16)
    hint_witness(cfg, "config")
    cfg[0] = root[0]
    cfg[1] = root[1]
    h01 = StackBuf(2)
    keccak(cfg[0:2], cfg[2:4], h01)
    h23 = StackBuf(2)
    keccak(cfg[4:6], cfg[6:8], h23)
    h45 = StackBuf(2)
    keccak(cfg[8:10], cfg[10:12], h45)
    h67 = StackBuf(2)
    keccak(cfg[12:14], cfg[14:16], h67)
    h03 = StackBuf(2)
    keccak(h01, h23, h03)
    h47 = StackBuf(2)
    keccak(h45, h67, h47)
    after = StackBuf(2)
    keccak(h03, h47, after)

    # The statement: the domain and the hash of the configuration before, then the one after and its inbox.
    ends = StackBuf(4)
    hint_witness(ends, "ends")
    x = StackBuf(2)
    keccak(ends[0:2], ends[2:4], x)
    y = StackBuf(2)
    keccak(after, cfg[8:10], y)
    out = StackBuf(2)
    keccak(x, y, out)
    p = GEN ** 0
    p[1] = out[0]
    p[GEN] = out[1]
    return
