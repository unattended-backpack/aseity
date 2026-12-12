# A stand-in fact program for the hub's own tests: the fact is the hash of a secret with itself. Proven plainly the
# secret is in the proof; proven in zero knowledge it is the prover's alone.
from snark_lib import *


def app_fact(out):
    # out: HeapBuf(2). The fact.
    secret = StackBuf(2)
    hint_witness(secret, "stub_secret")
    keccak(secret, secret, out[0:2])
    return
