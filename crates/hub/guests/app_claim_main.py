# What makes a leaf an app whose leaves may name a claim: app_main.py's wrapper, in two modes, for a source that
# defines `app_leaf(out, led, dom_0, dom_1)` and `app_proof(out, dom_0, dom_1)`, under the machine standard as
# app_main.py compiles it.
#
# In mode 0 the program is a leaf. `app_leaf` takes the ledger the machine starts from, returns the one it ends with,
# and writes eight cells at `out`: app_main.py's four (the kind's word before and after), then whether the leaf
# names a claim (zero or one) and the claim, two cells, then whether it ends partway through a message run in
# segments (zero or one). A leaf that names none publishes what app_main.py's does,
#
#   hash(program id | statement(domain, before, after, inbox) | APP_TAG_ONE),
#
# but a leaf that ends partway through a run states `H(inbox, "pcs/runs")` for the inbox: a word no run of the hub's
# ever consumes, so no settlement takes a span that ends there, and a machine never stands on chain partway through a
# message. A span over the whole run ends at a leaf that does not, and states the inbox itself.
#
# and the hub's plain lift takes it. A leaf that names claim c publishes
#
#   hash(that | hash(program id | c | APP_TAG_PROOF) | APP_TAG_CLAIM)
#
# and only the hub's claim lift takes it, which verifies beside it a zero-knowledge proof of this same program in
# mode 1 publishing c. In mode 1 `app_proof` writes c at `out`, two cells, and the program publishes
#
#   hash(program id | c | APP_TAG_PROOF).
#
# The three tags keep the three kinds of word apart. The program id, the domain and the mode are hinted.
APP_TAG_ONE = 28550396463183208
APP_TAG_PROOF = 28836273781372264
APP_TAG_CLAIM = 30799945714005352
# "pcs/runs": the standard's AS_TAG_RUNS.
APP_TAG_RUNS = 8317714695082697584


def app_statement(dom_0, dom_1, b_0, b_1, a_0, a_1, i_0, i_1):
    # hash(hash(domain, before), hash(after, inbox)): crates/hub's `statement`.
    left = StackBuf(2)
    keccak([dom_0, dom_1], [b_0, b_1], left)
    right = StackBuf(2)
    keccak([a_0, a_1], [i_0, i_1], right)
    st = StackBuf(2)
    keccak(left, right, st)
    return st[0], st[1]


def main():
    # The program's id, then the machine's domain, two cells each, then the mode.
    head = StackBuf(5)
    hint_witness(head, "app_head")
    mode = head[4]
    assert mode * mode == mode
    p = GEN ** 0
    if mode == 0:
        led = HeapBuf(AS_CELLS)
        hint_witness(led[0:AS_CELLS], "as_ledger")
        own = HeapBuf(8)
        last = app_leaf(own, led, head[2], head[3])
        b_0, b_1 = as_hash(own[GEN ** 0], own[GEN ** 1], led)
        a_0, a_1 = as_hash(own[GEN ** 2], own[GEN ** 3], last)
        running = own[GEN ** 7]
        assert running * running == running
        l0, l1 = as_inbox(last)
        # A span that ends partway through a run in segments, or inside a batch, states an inbox no settlement takes.
        inside = as_zero(last[GEN ** 19]) + 1
        inbox = StackBuf(2)
        if running + inside + running * inside == 1:
            keccak([l0, l1], [APP_TAG_RUNS, 0], inbox)
        else:
            inbox[0] = l0
            inbox[1] = l1
        st_0, st_1 = app_statement(head[2], head[3], b_0, b_1, a_0, a_1, inbox[0], inbox[1])
        one = StackBuf(2)
        keccak([head[0], head[1]], [st_0, st_1], one, tail=[APP_TAG_ONE, 0, 0, 0], len=80)
        named = own[GEN ** 4]
        assert named * named == named
        if named == 1:
            k = StackBuf(2)
            keccak([head[0], head[1]], [own[GEN ** 5], own[GEN ** 6]], k, tail=[APP_TAG_PROOF, 0, 0, 0], len=80)
            w = StackBuf(2)
            keccak([one[0], one[1]], [k[0], k[1]], w, tail=[APP_TAG_CLAIM, 0, 0, 0], len=80)
            p[1] = w[0]
            p[GEN] = w[1]
        else:
            p[1] = one[0]
            p[GEN] = one[1]
    else:
        c = HeapBuf(2)
        app_proof(c, head[2], head[3])
        w = StackBuf(2)
        keccak([head[0], head[1]], [c[1], c[GEN]], w, tail=[APP_TAG_PROOF, 0, 0, 0], len=80)
        p[1] = w[0]
        p[GEN] = w[1]
    return
