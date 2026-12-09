# A stand-in leaf for the tree's own tests: it advances a 32-byte value by one hash. The machine's leaf
# (crates/machine/guests/machine.py) has this same interface.


def bf_leaf(out):
    # out: HeapBuf(6). The value before (hinted, bound by the statement), the value after, and the inbox word,
    # which the stand-in sets to the value after.
    hint_witness(out[0:2], "bf_before")
    keccak(out[0:2], out[0:2], out[2:4])
    out[GEN ** 4] = out[GEN ** 2]
    out[GEN ** 5] = out[GEN ** 3]
    return
