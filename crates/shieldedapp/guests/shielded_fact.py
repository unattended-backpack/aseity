# The payment fact program (`crates/shielded`, `Published::payment_fact`): a shielded transaction, as the claim mode of
# `shielded.py` proves it, stated as a fact of the hub, compiled after `shielded.py` alone. It states
#
#   H(claim | slot | "shld/anc")
#
# where `claim` is what the claim mode claims (the machine's domain and the digest of the transaction's whole message)
# and `slot` is the history's slot of the anchor the transaction names, a word: a count below 2^32, then a zero cell.
# The domain and the slot are hinted: the domain is bound in the claim, and the slot is the maker's word, which the
# leaf holds to the history. The fact holds of the transaction wherever the machine stands, so the hub's fact node
# verifies it once, and every leaf that applies it after names no claim and lifts plainly.
#
# The slot is in the fact because the leaf must decide, from what the chain holds alone, whether the anchor is in the
# history. A root's absence from a history tree ordered by time has no proof, but what stands at one slot does.


def app_fact(out):
    dom = StackBuf(2)
    hint_witness(dom, "shf_domain")
    c = HeapBuf(2)
    app_proof(c, dom[0], dom[1])
    slot = StackBuf(2)
    hint_witness(slot, "shf_slot")
    sbits, swide = sh_small(slot[0])
    assert slot[1] == 0
    keccak_cells([c[1], c[GEN], slot[0], slot[1], SH_TAG_ANCHORED], out[0:2])
    return
