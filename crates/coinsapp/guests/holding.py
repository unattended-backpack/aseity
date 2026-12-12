# A fact program about a coins machine (crates/coins): a coin is held at a configuration. It states
#
#   H(configuration, H(id, H(key, value)))
#
# where the configuration is the hash the hub holds of a coins machine, opened by the standard (`as_hash`) from
# the root of its tree of coins and its ledger, and the coin of id `id` holding `value` wei for the key `key` is the
# tree's leaf at `id`. Its proof shows only that this configuration holds this coin: a configuration the hub pinned,
# of a machine of the coins kind, and the machine the reader trusts, are the reader's to check on L1
# (`contracts/src/hub/MachineFact.sol`). Anyone can prove it of any coin: it is a reading of state, which the
# machine's runs publish.
from snark_lib import *

# The depth of the tree of coins: an id's bits.
HD_DEPTH = 256


def app_fact(out):
    # out: HeapBuf(2). The ledger beside the tree's root, then the coin: its id, key and value, two cells each.
    led = HeapBuf(AS_CELLS)
    hint_witness(led[0:AS_CELLS], "as_ledger")
    coin = StackBuf(6)
    hint_witness(coin, "hd_coin")
    leaf = StackBuf(2)
    keccak(coin[2:4], coin[4:6], leaf)
    low = as_cell_bits(coin[0])
    high = as_cell_bits(coin[1])
    # The leaf climbs to the tree's root by the siblings the prover gives, the lowest first: with bit `k` of the id
    # set, the node at height `k` is the right child.
    sib = StackBuf(2 * HD_DEPTH)
    hint_witness(sib, "hd_path")
    node = StackBuf(2 * HD_DEPTH + 2)
    node[0] = leaf[0]
    node[1] = leaf[1]
    bits = StackBuf(HD_DEPTH)
    for k in unroll(0, 128):
        bits[k] = low[k]
        bits[128 + k] = high[k]
    for k in unroll(0, HD_DEPTH):
        b = bits[k]
        n0 = node[2 * k]
        n1 = node[2 * k + 1]
        s0 = sib[2 * k]
        s1 = sib[2 * k + 1]
        d0 = b * (n0 + s0)
        d1 = b * (n1 + s1)
        keccak([n0 + d0, n1 + d1], [s0 + d0, s1 + d1], node[2 * k + 2:2 * k + 4])
    c0, c1 = as_hash(node[2 * HD_DEPTH], node[2 * HD_DEPTH + 1], led)
    statement = StackBuf(2)
    keccak(coin[0:2], leaf, statement)
    keccak([c0, c1], statement, out[0:2])
    return
