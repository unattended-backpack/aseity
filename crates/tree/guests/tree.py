# The proof tree's node: zkDSL, appended to upstream's recursive verifier (vendor/leanVM/guests/lean_ethereum.py,
# everything through `verify_sub`, and `aggregate_claims`) and to a leaf that defines `bf_leaf`.
#
# One bytecode serves every node. A LEAF runs the machine: `bf_leaf` advances a configuration and reports the
# hashes before and after and the inbox word consumed so far. A JOIN verifies up to MAX_RECURSIONS sub-proofs OF
# THIS SAME BYTECODE whose statements chain: each child starts where the one before it stopped.
#
# What a node publishes is the hash of
#
#   iv | statement | deferred bytecode claim
#
# where `statement` is the machine's own (crates/machine: statement(domain, before, after, after.inbox)), `iv` is
# the proving environment (this bytecode and the proof system's version) and the deferred claim is upstream's:
# the one evaluation of the stacked bytecode that nothing in the tree checks and the outer verifier discharges.
# The outer verifier pins `iv` and `domain`: both are hinted here, and every child statement rebuilt below copies
# them, which is what keeps a whole tree on one bytecode and one chain.

# The cells of one boundary between children: a configuration hash, then its inbox word.
TREE_END = 4
# The cells a node's own ends take: the hash before, the hash after, the inbox word after.
TREE_OWN = 6


def tree_statement(dom_0, dom_1, b_0, b_1, a_0, a_1, i_0, i_1):
    # hash(hash(domain, before), hash(after, inbox)): crates/machine's `statement`, Codec.sol's `statement`.
    left = StackBuf(2)
    keccak([dom_0, dom_1], [b_0, b_1], left)
    right = StackBuf(2)
    keccak([a_0, a_1], [i_0, i_1], right)
    st = StackBuf(2)
    keccak(left, right, st)
    return st[0], st[1]


def tree_digest(iv_0, iv_1, st_0, st_1, defer):
    # A node's public input. The preimage is fixed-length (STMT_HEADER header cells, each a digest half, then the
    # DEFER_STMT_CELLS deferred words, 24 bytes each, two to three cells as upstream's `statement_digest` packs them),
    # so a plain hash. A parent rebuilds a child's with this same call, over its own `iv`.
    cells = StackBuf(STMT_CELLS)
    cells[0] = iv_0
    cells[1] = iv_1
    cells[2] = st_0
    cells[3] = st_1
    for p in unroll(0, STMT_PAIRS):
        pack_pair(cells, STMT_DEFER_OFF + 3 * p, defer[GEN ** (2 * p)], defer[GEN ** (2 * p + 1)])
    if const(DEFER_STMT_CELLS % 2 == 1):
        pack_last(cells, STMT_DEFER_OFF + 3 * STMT_PAIRS, defer[GEN ** (DEFER_STMT_CELLS - 1)])
    out = StackBuf(2)
    keccak_cells(cells, out)
    return out[0], out[1]


def tree_leaf(own, defer_stmt):
    bf_leaf(own)
    # A leaf has nothing to batch, so it defers the bytecode at the all-zeros point. The value rides a hint and
    # is checked nowhere here: whoever verifies the root discharges it.
    leaf_value = hint_witness("leaf_defer")
    for k in unroll(0, BYTECODE_VARS):
        defer_stmt[GEN ** k] = 0
    defer_stmt[GEN ** DEFER_STMT_BC_VALUE] = leaf_value
    return


def tree_join(n_children_g, iv_0, iv_1, dom_0, dom_1, own, defer_stmt):
    # Every HeapBuf's size is computed before the first call (zkDSL.md, where a buffer is reserved).
    child_pi_size = n_children_g * n_children_g
    child_fresh_size = n_children_g ** DEFER_SIZE
    child_carried_size = n_children_g ** DEFER_STMT_CELLS
    ends_size = (n_children_g * GEN) ** TREE_END
    g_squares = exponent_tables()
    child_pi = HeapBuf(child_pi_size)
    child_fresh = HeapBuf(child_fresh_size)
    child_carried = HeapBuf(child_carried_size)
    # Boundary k is where child k starts and child k - 1 stopped: n + 1 of them. A child's statement is rebuilt
    # from the boundary on each side of it, so two neighbours cannot disagree on where one ends and the next
    # begins: there is one cell for it. Boundary 0's inbox word is never read.
    ends = HeapBuf(ends_size)
    hint_witness(ends[0:2], "tree_before")
    for xc in mul_range(1, n_children_g):
        row = ends * xc ** TREE_END
        nxt = row * GEN ** TREE_END
        hint_witness(nxt[0:TREE_END], "tree_after")
        carried = child_carried * xc ** DEFER_STMT_CELLS
        hint_witness(carried[0:DEFER_STMT_CELLS], "child_defer")
        st_0, st_1 = tree_statement(dom_0, dom_1, row[GEN ** 0], row[GEN ** 1], nxt[GEN ** 0], nxt[GEN ** 1], nxt[GEN ** 2], nxt[GEN ** 3])
        pi_0, pi_1 = tree_digest(iv_0, iv_1, st_0, st_1, carried)
        pi = xc * xc
        child_pi[pi] = pi_0
        child_pi[pi * GEN] = pi_1
        verify_sub(pi_0, pi_1, iv_0, iv_1, g_squares, child_fresh * xc ** DEFER_SIZE)
    aggregate_claims(n_children_g, child_pi, child_fresh, child_carried, defer_stmt)
    last = ends * n_children_g ** TREE_END
    own[GEN ** 0] = ends[GEN ** 0]
    own[GEN ** 1] = ends[GEN ** 1]
    for k in unroll(0, TREE_END):
        own[GEN ** (2 + k)] = last[GEN ** k]
    return


def main():
    # The child count in the exponent, then the proving environment and the chain's domain, each two cells.
    head = StackBuf(5)
    hint_witness(head, "tree_head")
    n_children_g = head[0]
    assert log(n_children_g) < MAX_RECURSIONS + 1
    own = HeapBuf(TREE_OWN)
    defer_stmt = HeapBuf(DEFER_STMT_CELLS)
    if n_children_g == 1:
        tree_leaf(own, defer_stmt)
    else:
        tree_join(n_children_g, head[1], head[2], head[3], head[4], own, defer_stmt)
    st_0, st_1 = tree_statement(head[3], head[4], own[GEN ** 0], own[GEN ** 1], own[GEN ** 2], own[GEN ** 3], own[GEN ** 4], own[GEN ** 5])
    pi_0, pi_1 = tree_digest(head[1], head[2], st_0, st_1, defer_stmt)
    p = GEN ** 0
    p[1] = pi_0
    p[GEN] = pi_1
    return
