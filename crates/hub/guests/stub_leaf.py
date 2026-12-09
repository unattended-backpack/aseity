# A stand-in app for the hub's own tests: its leaf advances a 32-byte value by one hash. A real app's leaf
# (crates/machine/guests/machine.py behind a one-line shim) has this same interface.
from snark_lib import *


def app_leaf(out, dom_0, dom_1):
    # out: HeapBuf(6). The value before (hinted, bound by the statement), the value after, and the inbox word,
    # which the stand-in sets to the value after.
    hint_witness(out[0:2], "stub_before")
    keccak(out[0:2], out[0:2], out[2:4])
    out[GEN ** 4] = out[GEN ** 2]
    out[GEN ** 5] = out[GEN ** 3]
    return
