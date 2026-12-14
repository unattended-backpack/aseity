# A stand-in kind on the machine standard, for the hub's own tests: its word never changes, and it takes the
# messages the prover gives, each by its two streams' digests, which the inbox binds. After each it asks for the
# exit the prover names, which the standard makes only out of what the machine holds. A commitment or a cancel the
# standard rules on alone; a reveal claims the escrow's entry of its commitment.
from snark_lib import *

# The stand-in machine's epoch, 2^10 seconds, and its messages' lifetime in epochs.
STUB_EPOCH_LOG = 10
STUB_LIFE = 4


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
        # What the message is: 0 a message through the vault or staged, 1 a reveal, 2 a batch's marker, 3 an entry.
        what = hint_witness("stub_reveal")
        assert what * (what + 1) * (what + 2) * (what + 3) == 0
        if what == 2:
            # A marker: the stand-in's epoch is 2^10 seconds.
            v = as_marker(cur, mid, STUB_EPOCH_LOG)
            as_keep(mid, nxt)
        else:
            if what == 3:
                # An entry, for a machine without anchors whose lifetime is STUB_LIFE epochs: whether it applies is
                # the prover's word, which the standard holds to what it takes.
                rec = as_entry_read(cur, STUB_LIFE, 0, 0)
                applied = hint_witness("stub_apply")
                as_entry_take(cur, mid, rec, applied)
                as_keep(mid, nxt)
            else:
                d = StackBuf(4)
                hint_witness(d, "stub_digests")
                if what == 1:
                    # A reveal: its first digest, and the private commitment it claims the escrow's entry of.
                    r0, r1, w0, w1 = as_reveal(cur, mid, d[0], d[1], d[2], d[3])
                    ask = StackBuf(5)
                    hint_witness(ask, "stub_ask")
                    as_exit(mid, nxt, ask[0], ask[1], ask[2], ask[3], ask[4])
                else:
                    e, o0, o1, v0, v1, paid = as_take(cur, mid, d[0], d[1], d[2], d[3])
                    special = as_special(d[0], d[1], e)
                    if special == 1:
                        as_wei(mid, nxt, d[0], d[1], d[2], d[3], e, o0, o1, v0, v1, paid, 0)
                    else:
                        ask = StackBuf(5)
                        hint_witness(ask, "stub_ask")
                        as_exit(mid, nxt, ask[0], ask[1], ask[2], ask[3], ask[4])
    return run * count ** (2 * AS_CELLS)
