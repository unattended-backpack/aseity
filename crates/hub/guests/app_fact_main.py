# What makes a program a fact program the hub can state facts of: zkDSL appended to a source that defines
# `app_fact(out)`, compiled on its own (no verifier, no join) and padded to the hub's bytecode size.
#
# `app_fact(out)` writes two cells at `out`: the fact, 32 bytes whose meaning is the program's. The program publishes
#
#   hash(program id | fact | tag)
#
# The program id is hinted: the program cannot know it. The hub's fact node rebuilds the same word from the id it
# computes off this program's own rows, so a proof made with another id is stated of no program. A fact names no
# machine, no domain and no chain: it holds of the program wherever it is read. What a fact authorizes, and that it
# is used once, is the fact's to say: a program that means to authorize something puts it in the fact.
APP_TAG_FACT = 8386654022603535720


def main():
    # The program's id, two cells.
    head = StackBuf(2)
    hint_witness(head, "app_head")
    c = HeapBuf(2)
    app_fact(c)
    w = StackBuf(2)
    keccak([head[0], head[1]], [c[1], c[GEN]], w, tail=[APP_TAG_FACT, 0, 0, 0], len=80)
    p = GEN ** 0
    p[1] = w[0]
    p[GEN] = w[1]
    return
