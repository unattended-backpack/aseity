# A stand-in app for the hub's own tests: its leaf advances a 32-byte value, the kind's word, by one hash, and takes
# no message, so the ledger it ends with is the one it starts from. A real app's leaf
# (crates/machine/guests/machine.py behind a one-line shim) has this same interface.
from snark_lib import *


def app_leaf(out, led, dom_0, dom_1):
    # out: HeapBuf(4). The value before (hinted, bound by the statement) and the value after.
    hint_witness(out[0:2], "stub_before")
    keccak(out[0:2], out[0:2], out[2:4])
    return led
