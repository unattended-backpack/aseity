# A stand-in kind on the machine standard, for the hub's own tests: its word never changes, and it takes the
# messages the prover gives, each by its two streams' digests, which the inbox binds. After each it asks for the
# exit the prover names, a payment or a call with data, which the standard makes only out of what the machine holds.
# A commitment or a cancel the standard rules on alone.
from snark_lib import *

def app_leaf(out, led, dom_0, dom_1):
    hint_witness(out[0:2], "stub_before")
    out[GEN ** 2] = out[1]
    out[GEN ** 3] = out[GEN]
    count = hint_witness("stub_messages")
    assert log(count) < 64
    run = HeapBuf(count ** (2 * AS_CELLS) * GEN ** AS_CELLS)
    as_keep(led, run)
    for i in mul_range(1, count):
        cur = run * i ** (2 * AS_CELLS)
        mid = cur * GEN ** AS_CELLS
        nxt = mid * GEN ** AS_CELLS
        # What the message is: 0 a message through the vault, 1 a batch's marker, 2 an entry.
        what = hint_witness("stub_what")
        assert what * (what + 1) * (what + 2) == 0
        if what == 1:
            # A marker.
            v = as_marker(cur, mid)
            as_keep(mid, nxt)
        elif what == 2:
            # An entry: whether it applies is the prover's word, which the standard holds to what it takes.
            rec = as_entry_read(cur, 0)
            applied = hint_witness("stub_apply")
            as_entry_take(cur, mid, rec, applied)
            as_keep(mid, nxt)
        else:
            d = StackBuf(4)
            hint_witness(d, "stub_digests")
            o0, o1, v0, v1, paid = as_take(cur, mid, d[0], d[1], d[2], d[3])
            special = as_special(d[0], d[1])
            if special == 1:
                as_wei(mid, nxt, d[0], d[1], d[2], d[3], o0, o1, v0, v1, paid, 0)
            else:
                # The exit: its target, wei, data's digest, origin and owner, two cells each.
                ask = StackBuf(11)
                hint_witness(ask, "stub_ask")
                as_call(mid, nxt, ask[0], ask[1], ask[2], ask[3], ask[4], ask[5], ask[6], ask[7], ask[8], ask[9], ask[10])
    return run * count ** (2 * AS_CELLS)
