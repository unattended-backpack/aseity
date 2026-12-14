# The hub's node: zkDSL, appended to upstream's recursive verifier (vendor/leanVM/guests/lean_ethereum.py,
# everything through `verify_sub`, and `aggregate_claims`). It holds no app: an app is a program of its own.
#
# One bytecode serves every node, in five kinds.
#
# - A LIFT verifies one proof of an APP: another program, padded to this bytecode's size. Verifying a proof
#   leaves one claim on the verified program's bytecode. For a child of this bytecode the claim is deferred and
#   batched upward; for an app it is answered here. The lift is given the app's rows, hashes them to the app's
#   id, and evaluates them at the claim's point. The app published hash(id | statement | tag), so its transcript
#   was seeded with the id of the rows evaluated here: its IV, which upstream derives from the bytecode, is a
#   free hint.
# - A CLAIM LIFT verifies two proofs of one app: a plain proof of a leaf that names a claim (guests/app_claim_main.py),
#   and a zero-knowledge proof of the same program that makes that claim, verified by upstream's zero-knowledge
#   verifier (guests/zk.py, `zk_verify_execution`). It answers both bytecode claims from the one image, so the
#   claim is the app's own and no other program's. The leaf is anyone's to prove; the claim's proof is whoever
#   holds its secrets', and the node's own proof is plain, as every node's is. The two verifiers open their stacks
#   by different tables, so the zero-knowledge one calls its own copy of the opening (`zh_` functions over `ZH_`
#   tables, made when the guest is assembled).
# - A FACT verifies one proof of a FACT PROGRAM (guests/app_fact_main.py), plain or zero-knowledge, and publishes
#   what it states: hash(program id | fact | HUB_TAG_FACT). A fact is about no machine and no history. It holds of
#   the program forever, so any number of nodes may state it, in any order, under any root. The fact's word is the
#   proof's public input, so the program's own transcript was seeded with its id, as a lift's is; the rows evaluated
#   at the verification's claim are what bind the proof to that id, and its IV is a free hint.
# - A CHAIN verifies up to MAX_RECURSIONS nodes OF THIS BYTECODE that are of one app and one machine and whose
#   statements chain: each child starts where the one before it stopped.
# - A BUNDLE verifies up to MAX_RECURSIONS nodes of this bytecode and publishes the list of their words, in
#   order: one proof for the spans of several machines. A settlement contract takes bundles.
#
# What a node publishes is the hash of
#
#   iv | word | deferred bytecode claim
#
# A lift's or a chain's word is hash(app id | statement | HUB_TAG_ONE); a fact's is hash(program id | fact | HUB_TAG_FACT). A bundle's is the hash of its children's
# words, zero-filled to MAX_RECURSIONS, then a cell holding HUB_TAG_LIST and the child count. The two tags keep
# a list of two apart from a single word, and no kind of node passes for another.

# The cells of one boundary between a chain's children: a configuration hash, then its inbox word.
HUB_END = 4
HUB_LIST = 2 * MAX_RECURSIONS
# Tags, each the low limb of the cell that ends a hash: "hub/prog", "hub/one", "hub/list" as little-endian words.
HUB_TAG_PROGRAM = 7453301734478345576
HUB_TAG_ONE = 28550396463183208
HUB_TAG_LIST = 8391166444093732200
# "hub/prf" and "hub/clm": a claim's proof's word, and a leaf's that names one (guests/app_claim_main.py).
HUB_TAG_PROOF = 28836273781372264
HUB_TAG_CLAIM = 30799945714005352
# "hub/fact": a fact's word (guests/app_fact_main.py).
HUB_TAG_FACT = 8386654022603535720
# "hub/cred", as the difference from "hub/fact" a field element adds: what a credential's proof publishes in place of
# a fact's tag (docs/posted-standard.md). And "hub/msg", a message node's word.
HUB_TAG_FACT_TO_CRED = 1154631266662875136
HUB_TAG_MSG = 29118835384808808
# "hub/bfct": a batch fact (docs/posted-standard.md, "Batch fact").
HUB_TAG_BFCT = 8386659502981805416

# An app's image: its rows in pages of APP_PAGE, a row the 13 words of a bytecode tuple (opcode, then twelve
# operands) as seven cells, two words a cell and the last cell one word. A page is hashed as APP_PAGE_CHUNKS
# blocks of APP_CHUNK cells: its 3584 row cells, then three cells that the id binds and nothing reads.
APP_ROW_CELLS = 7
APP_PAGE_LOG = 9
APP_PAGE = 2 ** APP_PAGE_LOG
APP_CHUNK = 17
APP_PAGE_CHUNKS = 211
APP_PAGE_SPAN = APP_PAGE_CHUNKS * APP_CHUNK
APP_STATE = 13
# The most pages an app may have: a lift reads them all, so an app past this has no proof.
APP_PAGES_MAX = 256
# The bus coordinate of a tuple's opcode (isa: OPCODE_SLOT), and the opcode every row past an app's last page
# holds: the compiler pads a program with SET of zero at offset zero (OP_SET, then the offset g^0 = 1).
APP_SLOT = 3
APP_PAD_OPCODE = 2
# Where an eqtree's last level starts.
APP_LO_AT = 2 ** APP_PAGE_LOG - 2
APP_HI_LOG = BYTECODE_LOG - APP_PAGE_LOG
APP_HI_AT = 2 ** APP_HI_LOG - 2
APP_SLOT_AT = 2 ** LOG2_BYTECODE_COLS - 2 + APP_SLOT


def hub_statement(dom_0, dom_1, b_0, b_1, a_0, a_1, i_0, i_1):
    # hash(hash(domain, before), hash(after, inbox)): crates/hub's `statement`, the contract's `statement`.
    left = StackBuf(2)
    keccak([dom_0, dom_1], [b_0, b_1], left)
    right = StackBuf(2)
    keccak([a_0, a_1], [i_0, i_1], right)
    st = StackBuf(2)
    keccak(left, right, st)
    return st[0], st[1]


def hub_word(p_0, p_1, s_0, s_1):
    # The word of one machine's span: its app's id, then its statement. Eighty bytes: no step of a transcript is.
    w = StackBuf(2)
    keccak([p_0, p_1], [s_0, s_1], w, tail=[HUB_TAG_ONE, 0, 0, 0], len=80)
    return w[0], w[1]


def hub_digest(iv_0, iv_1, w_0, w_1, defer):
    # A node's public input. The preimage is fixed-length (STMT_HEADER header cells, then the DEFER_STMT_CELLS
    # deferred cells), so a plain hash. A parent rebuilds a child's with this same call, over its own `iv`.
    cells = StackBuf(STMT_CELLS)
    cells[0] = iv_0
    cells[1] = iv_1
    cells[2] = w_0
    cells[3] = w_1
    for i in unroll(0, DEFER_STMT_CELLS):
        cells[STMT_DEFER_OFF + i] = defer[GEN ** i]
    out = StackBuf(2)
    keccak_cells(cells, out)
    return out[0], out[1]


def app_identity(pages, chunks, image):
    # An app's id: the hash of its image, a block of APP_CHUNK cells at a time, then of its page count and a tag.
    # Every cell of `image` is hinted here and bound by the id.
    chain = HeapBuf((chunks * GEN) ** APP_STATE)
    for k in unroll(0, APP_STATE):
        chain[GEN ** k] = 0
    for i in mul_range(1, chunks):
        st = chain * i ** APP_STATE
        nxt = st * GEN ** APP_STATE
        blk = image * i ** APP_CHUNK
        hint_witness(blk[0:APP_CHUNK], "app_block")
        keccak_cells(blk[0:APP_CHUNK], nxt[0:APP_STATE], state=st[0:APP_STATE], final=0)
    last = chain * chunks ** APP_STATE
    digest = StackBuf(2)
    keccak_cells([pages, HUB_TAG_PROGRAM], digest, state=last[0:APP_STATE])
    return digest[0], digest[1]


def app_page(page, eqs, lo):
    # The sum over one page's rows of lo[row] times the row's value: its 13 words under the slot weights. A cell
    # is two words of K, which its limbs are; the last cell is one.
    sums = HeapBuf(APP_PAGE + 1)
    sums[1] = 0
    for r in mul_range(1, GEN ** APP_PAGE):
        row = page * r ** APP_ROW_CELLS
        v = 0
        for j in unroll(0, APP_ROW_CELLS - 1):
            a, b = split_limbs(row[GEN ** j])
            v += eqs[GEN ** (APP_SLOT_AT + 2 * j)] * a + eqs[GEN ** (APP_SLOT_AT + 2 * j + 1)] * b
        last = row[GEN ** (APP_ROW_CELLS - 1)]
        assert_in_k(last, last)
        v += eqs[GEN ** (APP_SLOT_AT + 2 * (APP_ROW_CELLS - 1))] * last
        sums[r * GEN] = sums[r] + lo[r * GEN ** APP_LO_AT] * v
    return sums[GEN ** APP_PAGE]


def app_evaluate(pages, image, claim):
    # The app's stacked bytecode at the point of `claim`, held to the claim's value. The point is the pc's
    # BYTECODE_LOG coordinates, low bit first, then the slot's; a row's weight is lo[row in page] * hi[page].
    # Past the last page every row is the padding row, whose weight is what the pages' weights leave of one.
    acc_size = (pages * GEN) ** 2
    eqs = HeapBuf(2 ** (LOG2_BYTECODE_COLS + 1) - 2)
    lo = HeapBuf(2 ** (APP_PAGE_LOG + 1) - 2)
    hi = HeapBuf(2 ** (APP_HI_LOG + 1) - 2)
    acc = HeapBuf(acc_size)
    eqtree(claim * GEN ** BYTECODE_LOG, eqs, LOG2_BYTECODE_COLS)
    eqtree(claim, lo, APP_PAGE_LOG)
    eqtree(claim * GEN ** APP_PAGE_LOG, hi, APP_HI_LOG)
    acc[1] = 0
    acc[GEN] = 0
    for p in mul_range(1, pages):
        s = app_page(image * p ** APP_PAGE_SPAN, eqs, lo)
        w = hi[p * GEN ** APP_HI_AT]
        cur = acc * p ** 2
        nxt = cur * GEN ** 2
        nxt[1] = cur[1] + w * s
        nxt[GEN] = cur[GEN] + w
    end = acc * pages ** 2
    pad = eqs[GEN ** APP_SLOT_AT] * GEN ** APP_PAD_OPCODE + eqs[GEN ** (APP_SLOT_AT + 1)]
    assert end[1] + pad * (1 + end[GEN]) == claim[GEN ** FRESH_BC_VALUE]
    return


def hub_lift(pages, s_0, s_1, civ_0, civ_1, word, defer_stmt):
    chunks = pages ** APP_PAGE_CHUNKS
    image_size = pages ** APP_PAGE_SPAN
    image = HeapBuf(image_size)
    fresh = HeapBuf(DEFER_SIZE)
    g_squares = exponent_tables()
    p_0, p_1 = app_identity(pages, chunks, image)
    w_0, w_1 = hub_word(p_0, p_1, s_0, s_1)
    verify_sub(w_0, w_1, civ_0, civ_1, g_squares, fresh, 0)
    app_evaluate(pages, image, fresh)
    # A lift has nothing of this bytecode to batch, so it defers the bytecode at the all-zeros point. The value
    # rides a hint and is checked nowhere here: whoever verifies the root discharges it.
    leaf_value = hint_witness("leaf_defer")
    for k in unroll(0, BYTECODE_VARS):
        defer_stmt[GEN ** k] = 0
    defer_stmt[GEN ** DEFER_STMT_BC_VALUE] = leaf_value
    word[1] = w_0
    word[GEN] = w_1
    return


def hub_lift_node(word, defer_stmt):
    # The app's page count in the exponent, its leaf's statement, and the IV its proof was made under.
    lift = StackBuf(5)
    hint_witness(lift, "lift_head")
    assert log(lift[0]) < APP_PAGES_MAX + 1
    hub_lift(lift[0], lift[1], lift[2], lift[3], lift[4], word, defer_stmt)
    return


def hub_claim_lift_node(word, defer_stmt):
    # The app's page count in the exponent, its leaf's statement, the IV the leaf was proven under, the claim the
    # leaf names, and the IV the claim's proof was made under. Each IV is a free hint, as a lift's is: the rows
    # evaluated at each proof's claim are what bind it to this app.
    lift = StackBuf(9)
    hint_witness(lift, "lift_head")
    assert log(lift[0]) < APP_PAGES_MAX + 1
    pages = lift[0]
    chunks = pages ** APP_PAGE_CHUNKS
    image = HeapBuf(pages ** APP_PAGE_SPAN)
    fresh = HeapBuf(DEFER_SIZE)
    g_squares = exponent_tables()
    p_0, p_1 = app_identity(pages, chunks, image)
    w_0, w_1 = hub_word(p_0, p_1, lift[1], lift[2])
    # The proof's word, of this app's id and the claim, and the leaf's, which names it.
    k = StackBuf(2)
    keccak([p_0, p_1], [lift[5], lift[6]], k, tail=[HUB_TAG_PROOF, 0, 0, 0], len=80)
    named = StackBuf(2)
    keccak([w_0, w_1], [k[0], k[1]], named, tail=[HUB_TAG_CLAIM, 0, 0, 0], len=80)
    verify_sub(named[0], named[1], lift[3], lift[4], g_squares, fresh, 0)
    app_evaluate(pages, image, fresh)
    fsiv = HeapBuf(2)
    fsiv[1] = lift[7]
    fsiv[GEN] = lift[8]
    pib = HeapBuf(2)
    pib[1] = k[0]
    pib[GEN] = k[1]
    claim = HeapBuf(const(BYTECODE_VARS + 1))
    zk_verify_execution(fsiv, pib, claim)
    app_evaluate(pages, image, claim)
    # As the plain lift: nothing of this bytecode to batch, the bytecode deferred at the all-zeros point.
    leaf_value = hint_witness("leaf_defer")
    for j in unroll(0, BYTECODE_VARS):
        defer_stmt[GEN ** j] = 0
    defer_stmt[GEN ** DEFER_STMT_BC_VALUE] = leaf_value
    word[1] = w_0
    word[GEN] = w_1
    return


def hub_fact_node(word, defer_stmt):
    # The program's page count in the exponent, the fact, the IV its proof was made under, and whether the proof is
    # zero-knowledge (one) or plain (zero). Every buffer is reserved ahead of the branch.
    lift = StackBuf(6)
    hint_witness(lift, "lift_head")
    assert log(lift[0]) < APP_PAGES_MAX + 1
    zk = lift[5]
    assert zk * zk == zk
    # A message node (docs/posted-standard.md, "Message word") is this node told one more thing: whether the proof is
    # a credential (one) or a fact (zero), and a credential's machine and kind, a word each. A credential's proof is
    # zero-knowledge and publishes hash(program id | outputs' hash | "hub/cred"); the node claims the message word
    # hash(machine | kind | program id | outputs' hash | "hub/msg"), 144 bytes, which no other node's word is as long as.
    message = StackBuf(5)
    hint_witness(message, "fact_message")
    m = message[0]
    assert m * m == m
    assert m * (zk + 1) == 0
    tag = HUB_TAG_FACT + m * HUB_TAG_FACT_TO_CRED
    mw = StackBuf(2)
    pages = lift[0]
    chunks = pages ** APP_PAGE_CHUNKS
    image = HeapBuf(pages ** APP_PAGE_SPAN)
    fresh = HeapBuf(DEFER_SIZE)
    claim = HeapBuf(const(BYTECODE_VARS + 1))
    fsiv = HeapBuf(2)
    pib = HeapBuf(2)
    g_squares = exponent_tables()
    p_0, p_1 = app_identity(pages, chunks, image)
    f = StackBuf(2)
    keccak([p_0, p_1], [lift[1], lift[2]], f, tail=[tag, 0, 0, 0], len=80)
    if zk == 0:
        verify_sub(f[0], f[1], lift[3], lift[4], g_squares, fresh, 0)
        app_evaluate(pages, image, fresh)
    else:
        fsiv[1] = lift[3]
        fsiv[GEN] = lift[4]
        pib[1] = f[0]
        pib[GEN] = f[1]
        zk_verify_execution(fsiv, pib, claim)
        app_evaluate(pages, image, claim)
    # As the lift: nothing of this bytecode to batch, the bytecode deferred at the all-zeros point.
    leaf_value = hint_witness("leaf_defer")
    for j in unroll(0, BYTECODE_VARS):
        defer_stmt[GEN ** j] = 0
    defer_stmt[GEN ** DEFER_STMT_BC_VALUE] = leaf_value
    if m == 0:
        word[1] = f[0]
        word[GEN] = f[1]
    else:
        keccak_cells([message[1], message[2], message[3], message[4], p_0, p_1, lift[1], lift[2], HUB_TAG_MSG], mw[0:2])
        word[1] = mw[0]
        word[GEN] = mw[1]
    return


def hub_chain(n_children_g, iv_0, iv_1, word, defer_stmt):
    # Every HeapBuf's size is computed before the first call (zkDSL.md, where a buffer is reserved).
    child_pi_size = n_children_g * n_children_g
    child_fresh_size = n_children_g ** DEFER_SIZE
    child_carried_size = n_children_g ** DEFER_STMT_CELLS
    ends_size = (n_children_g * GEN) ** HUB_END
    child_pi = HeapBuf(child_pi_size)
    child_fresh = HeapBuf(child_fresh_size)
    child_carried = HeapBuf(child_carried_size)
    # Boundary k is where child k starts and child k - 1 stopped: n + 1 of them. A child's statement is rebuilt
    # from the boundary on each side of it, so two neighbours cannot disagree on where one ends and the next
    # begins: there is one cell for it. Boundary 0's inbox word is never read.
    ends = HeapBuf(ends_size)
    g_squares = exponent_tables()
    # The app's id and the machine's domain, the same for every child and for this node.
    meta = StackBuf(4)
    hint_witness(meta, "chain_meta")
    hint_witness(ends[0:2], "chain_before")
    for xc in mul_range(1, n_children_g):
        row = ends * xc ** HUB_END
        nxt = row * GEN ** HUB_END
        hint_witness(nxt[0:HUB_END], "chain_after")
        carried = child_carried * xc ** DEFER_STMT_CELLS
        hint_witness(carried[0:DEFER_STMT_CELLS], "child_defer")
        st_0, st_1 = hub_statement(meta[2], meta[3], row[GEN ** 0], row[GEN ** 1], nxt[GEN ** 0], nxt[GEN ** 1], nxt[GEN ** 2], nxt[GEN ** 3])
        w_0, w_1 = hub_word(meta[0], meta[1], st_0, st_1)
        pi_0, pi_1 = hub_digest(iv_0, iv_1, w_0, w_1, carried)
        pi = xc * xc
        child_pi[pi] = pi_0
        child_pi[pi * GEN] = pi_1
        verify_sub(pi_0, pi_1, iv_0, iv_1, g_squares, child_fresh * xc ** DEFER_SIZE, 0)
    aggregate_claims(n_children_g, child_pi, child_fresh, child_carried, defer_stmt, g_squares * GEN ** WIN_TAB_AT)
    last = ends * n_children_g ** HUB_END
    st_0, st_1 = hub_statement(meta[2], meta[3], ends[GEN ** 0], ends[GEN ** 1], last[GEN ** 0], last[GEN ** 1], last[GEN ** 2], last[GEN ** 3])
    w_0, w_1 = hub_word(meta[0], meta[1], st_0, st_1)
    word[1] = w_0
    word[GEN] = w_1
    return


def hub_bundle(n_children_g, iv_0, iv_1, word, defer_stmt):
    child_pi_size = n_children_g * n_children_g
    child_fresh_size = n_children_g ** DEFER_SIZE
    child_carried_size = n_children_g ** DEFER_STMT_CELLS
    child_pi = HeapBuf(child_pi_size)
    child_fresh = HeapBuf(child_fresh_size)
    child_carried = HeapBuf(child_carried_size)
    lst = HeapBuf(HUB_LIST)
    g_squares = exponent_tables()
    # Every entry is hinted. The first `n` are the children's words, each held to a proof below. The rest are
    # hashed as given, beside the count: a verifier that fills them with zeros accepts no other filling.
    hint_witness(lst[0:HUB_LIST], "bundle_words")
    for xc in mul_range(1, n_children_g):
        entry = lst * xc ** 2
        carried = child_carried * xc ** DEFER_STMT_CELLS
        hint_witness(carried[0:DEFER_STMT_CELLS], "child_defer")
        pi_0, pi_1 = hub_digest(iv_0, iv_1, entry[GEN ** 0], entry[GEN ** 1], carried)
        pi = xc * xc
        child_pi[pi] = pi_0
        child_pi[pi * GEN] = pi_1
        verify_sub(pi_0, pi_1, iv_0, iv_1, g_squares, child_fresh * xc ** DEFER_SIZE, 0)
    aggregate_claims(n_children_g, child_pi, child_fresh, child_carried, defer_stmt, g_squares * GEN ** WIN_TAB_AT)
    cells = StackBuf(HUB_LIST + 1)
    for k in unroll(0, HUB_LIST):
        cells[k] = lst[GEN ** k]
    cells[HUB_LIST] = HUB_TAG_LIST + Y_TOWER * n_children_g
    out = StackBuf(2)
    keccak_cells(cells, out)
    word[1] = out[0]
    word[GEN] = out[1]
    return


def hub_batch_node(iv_0, iv_1, word, defer_stmt):
    # A batch node (docs/posted-standard.md, "Batch fact"): verifies one aggregate under the deferred claim it
    # carries, the header, holds the bytes it verified to the upload's fingerprint U (`bind_check`), and states the
    # batch fact over the hinted batch id, U, H(header) and the aggregate's word. The hub holds the four to its record.
    child_pi = HeapBuf(GEN ** 2)
    child_fresh = HeapBuf(GEN ** DEFER_SIZE)
    child_carried = HeapBuf(GEN ** DEFER_STMT_CELLS)
    bind = HeapBuf(GEN ** (BIND_HEAD + BIND_REC * LIG_MAX_LEVELS))
    g_squares = exponent_tables()
    # The aggregate's word, then the batch id.
    batch = StackBuf(4)
    hint_witness(batch, "batch_words")
    hint_witness(child_carried[0:DEFER_STMT_CELLS], "child_defer")
    pi_0, pi_1 = hub_digest(iv_0, iv_1, batch[0], batch[1], child_carried)
    child_pi[GEN ** 0] = pi_0
    child_pi[GEN ** 1] = pi_1
    verify_sub(pi_0, pi_1, iv_0, iv_1, g_squares, child_fresh, bind)
    aggregate_claims(GEN, child_pi, child_fresh, child_carried, defer_stmt, g_squares * GEN ** WIN_TAB_AT)
    u_0, u_1 = bind_check(bind, g_squares)
    header = StackBuf(2)
    keccak_cells([child_carried[GEN ** k] for k in unroll(0, DEFER_STMT_CELLS)], header)
    out = StackBuf(2)
    keccak_cells([batch[2], batch[3], u_0, u_1, header[0], header[1], batch[0], batch[1], HUB_TAG_BFCT, 0], out)
    word[1] = out[0]
    word[GEN] = out[1]
    return


def hub_join(kind, n_children_g, iv_0, iv_1, word, defer_stmt):
    # A join of no children would publish a word no proof stands behind.
    assert log(n_children_g) < MAX_RECURSIONS + 1
    assert n_children_g != 1
    if kind == GEN:
        hub_chain(n_children_g, iv_0, iv_1, word, defer_stmt)
    else:
        hub_bundle(n_children_g, iv_0, iv_1, word, defer_stmt)
    return


def main():
    # The node's kind, its child count in the exponent, then this bytecode's IV, two cells.
    head = StackBuf(4)
    hint_witness(head, "hub_head")
    word = HeapBuf(2)
    defer_stmt = HeapBuf(DEFER_STMT_CELLS)
    if head[0] == 1:
        hub_lift_node(word, defer_stmt)
    elif head[0] == GEN ** 3:
        hub_claim_lift_node(word, defer_stmt)
    elif head[0] == GEN ** 4:
        hub_fact_node(word, defer_stmt)
    elif head[0] == GEN ** 5:
        hub_batch_node(head[2], head[3], word, defer_stmt)
    else:
        hub_join(head[0], head[1], head[2], head[3], word, defer_stmt)
    pi_0, pi_1 = hub_digest(head[2], head[3], word[GEN ** 0], word[GEN ** 1], defer_stmt)
    p = GEN ** 0
    p[1] = pi_0
    p[GEN] = pi_1
    return
