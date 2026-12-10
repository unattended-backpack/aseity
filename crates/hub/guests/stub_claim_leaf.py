# A stand-in app under the claim wrapper, for the hub's own tests. A claim is the hash of a secret with the machine's
# domain: its proof is told the secret. The leaf sets the value to a claim, and names it or not.
from snark_lib import *


def app_leaf(out, dom_0, dom_1):
    # out: HeapBuf(9). The value before (hinted, bound by the statement), the value after, which is the claim, the
    # inbox word, set to it too, then whether the leaf names the claim, and the claim.
    hint_witness(out[0:2], "stub_before")
    hint_witness(out[2:4], "stub_claim")
    out[GEN ** 4] = out[GEN ** 2]
    out[GEN ** 5] = out[GEN ** 3]
    hint_witness(out[6:7], "stub_named")
    out[GEN ** 7] = out[GEN ** 2]
    out[GEN ** 8] = out[GEN ** 3]
    return


def app_proof(out, dom_0, dom_1):
    # out: HeapBuf(2). The claim: the secret's hash with the domain.
    secret = StackBuf(2)
    hint_witness(secret, "stub_secret")
    keccak(secret, [dom_0, dom_1], out[0:2])
    return
