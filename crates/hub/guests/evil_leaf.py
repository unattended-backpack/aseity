# An app that checks nothing, for the hub's own tests: its leaf publishes whatever span it is told, the kind's word
# before and after and the ledger it ends with.
from snark_lib import *


def app_leaf(out, led, dom_0, dom_1):
    hint_witness(out[0:4], "evil_ends")
    last = HeapBuf(AS_CELLS)
    hint_witness(last[0:AS_CELLS], "evil_ledger")
    return last
