# A fact program: a hash lock. Whoever knows a secret whose hash with itself is the lock states hash(lock, payload)
# for any payload they choose. The contract that reads the fact (contracts/src/hub/FactVault.sol) builds the payload
# itself, from what it is to do, so the fact authorizes that and nothing else.
from snark_lib import *


def app_fact(out):
    # out: HeapBuf(2). The fact: the lock, then the payload, hashed.
    secret = StackBuf(2)
    hint_witness(secret, "lock_secret")
    lock = StackBuf(2)
    keccak(secret, secret, lock)
    payload = StackBuf(2)
    hint_witness(payload, "lock_payload")
    keccak(lock, payload, out[0:2])
    return
