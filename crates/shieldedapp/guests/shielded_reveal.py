# A reveal's credential (`shielded::Transaction::reveal_outputs`): a shielded transaction that brings in the wei of
# a private commitment posted through the vault, compiled after `shielded.py` alone under the hub's credential
# wrapper. The outputs are a spend's, sixteen cells, but the message's hash is of the reveal's payload: the
# transaction's message, then the commitment `c` it opens, the number of the escrow's entry it claims and the wei it
# brings in, a word each. It shows that `c` is the private commitment of the message's digest under a blind its maker
# keeps, that the wei is a note's value (below 2^128) and balances the transaction, and that its second input is
# worth nothing (plan v4, decision 15). The entry's number is hinted and otherwise unconstrained: the leaf holds it,
# with `c` and the wei, to the escrow's entry it claims.


def app_fact(out):
    pl = HeapBuf(6)
    hint_witness(pl[0:6], "sh_place")
    expiry = StackBuf(2)
    hint_witness(expiry, "sh_expiry")
    # The wei, as a word; the blind; the entry's number, as a word.
    op = StackBuf(6)
    hint_witness(op, "sh_open")
    assert op[0] == 0
    msg = HeapBuf(SH_MESSAGE_CHUNKS * SH_CHUNK)
    xb = sh_transaction(pl, op[1], msg)
    assert xb == 0
    d0, d1 = sh_digest(msg, GEN ** SH_MESSAGE_CHUNKS, const(SH_MESSAGE_BYTES))
    c0, c1 = as_commit(d0, d1, op[2], op[3])
    pay = HeapBuf(SH_REVEAL_CELLS)
    for k in unroll(0, SH_MESSAGE_CELLS):
        pay[GEN ** k] = msg[GEN ** k]
    pay[GEN ** SH_MESSAGE_CELLS] = c0
    pay[GEN ** (SH_MESSAGE_CELLS + 1)] = c1
    pay[GEN ** (SH_MESSAGE_CELLS + 2)] = op[4]
    pay[GEN ** (SH_MESSAGE_CELLS + 3)] = op[5]
    pay[GEN ** (SH_MESSAGE_CELLS + 4)] = op[0]
    pay[GEN ** (SH_MESSAGE_CELLS + 5)] = op[1]
    m = StackBuf(2)
    keccak_cells(pay[0:SH_REVEAL_CELLS], m)
    keccak_cells([m[0], m[1], pl[GEN ** 0], pl[GEN ** 1], pl[GEN ** 2], pl[GEN ** 3], pl[GEN ** 4], pl[GEN ** 5], expiry[0], expiry[1], 0, SH_TWO_HI, msg[GEN ** 4], msg[GEN ** 5], msg[GEN ** 6], msg[GEN ** 7]], out[0:2])
    return
