# A spend's credential (`shielded::Transaction::outputs`): a shielded transaction, compiled after `shielded.py` alone
# under the hub's credential wrapper, which publishes `H(pid | H(outputs) | "hub/cred")`. The outputs are the
# standard's (`docs/posted-standard.md`, "Credential outputs"): the message's hash, the chain, the hub, the machine,
# the expiry and two tags, sixteen cells. The place is hinted and the tags derive from the same cells the outputs
# carry, which the hub checks against its own at append. The expiry is hinted and otherwise unconstrained: the leaf
# holds it to the anchor's record.


def app_fact(out):
    pl = HeapBuf(6)
    hint_witness(pl[0:6], "sh_place")
    expiry = StackBuf(2)
    hint_witness(expiry, "sh_expiry")
    msg = HeapBuf(SH_MESSAGE_CHUNKS * SH_CHUNK)
    xb = sh_transaction(pl, 0, msg)
    m = StackBuf(2)
    keccak_cells(msg[0:SH_MESSAGE_CELLS], m)
    keccak_cells([m[0], m[1], pl[GEN ** 0], pl[GEN ** 1], pl[GEN ** 2], pl[GEN ** 3], pl[GEN ** 4], pl[GEN ** 5], expiry[0], expiry[1], 0, SH_TWO_HI, msg[GEN ** 4], msg[GEN ** 5], msg[GEN ** 6], msg[GEN ** 7]], out[0:2])
    return
