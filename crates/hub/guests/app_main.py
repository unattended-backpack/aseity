# What makes a leaf an app the hub can lift: zkDSL appended to the machine standard (crates/aseity, `as_*`) and to a
# source that defines `app_leaf(out, led, dom_0, dom_1)`, compiled on its own (no verifier, no join) and padded to
# the hub's bytecode size.
#
# The wrapper reads the ledger the machine starts from (`as_ledger`: its inbox, purse and outbox) and hands it to
# `app_leaf`, which advances the machine and returns the ledger it ends with, having written four cells at `out`:
# the kind's word before and after. The wrapper hashes each configuration as the standard has it,
# `H(H(app, inbox), H(held, H(outbox, exits)))`, so every app is a machine of the standard. `dom_0` and `dom_1` are
# the machine's domain, the very cells the statement below is hashed over: what an app binds to them (a signature,
# say) is bound to the one machine the proof can settle on. The program publishes
#
#   hash(program id | statement(domain, before, after, inbox) | tag)
#
# The program id and the domain are hinted: the program cannot know either. The hub's lift rebuilds the same
# word from the id it computes off this program's own rows, so a proof made with another id lifts nowhere, and
# the settlement contract rebuilds it from the machine's own domain.
APP_TAG_ONE = 28550396463183208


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
    # The program's id, then the machine's domain, two cells each.
    head = StackBuf(4)
    hint_witness(head, "app_head")
    led = HeapBuf(AS_CELLS)
    hint_witness(led[0:AS_CELLS], "as_ledger")
    own = HeapBuf(4)
    last = app_leaf(own, led, head[2], head[3])
    b_0, b_1 = as_hash(own[GEN ** 0], own[GEN ** 1], led)
    a_0, a_1 = as_hash(own[GEN ** 2], own[GEN ** 3], last)
    l0, l1 = as_inbox(last)
    # A span that ends inside a batch states an inbox no settlement takes.
    inbox = StackBuf(2)
    if last[GEN ** 19] == 0:
        inbox[0] = l0
        inbox[1] = l1
    else:
        keccak([l0, l1], [AS_TAG_RUNS, 0], inbox)
    st_0, st_1 = app_statement(head[2], head[3], b_0, b_1, a_0, a_1, inbox[0], inbox[1])
    w = StackBuf(2)
    keccak([head[0], head[1]], [st_0, st_1], w, tail=[APP_TAG_ONE, 0, 0, 0], len=80)
    p = GEN ** 0
    p[1] = w[0]
    p[GEN] = w[1]
    return
