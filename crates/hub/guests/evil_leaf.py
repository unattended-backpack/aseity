# An app that checks nothing, for the hub's own tests: its leaf publishes whatever span it is told.
from snark_lib import *


def app_leaf(out, dom_0, dom_1):
    hint_witness(out[0:6], "evil_ends")
    return
