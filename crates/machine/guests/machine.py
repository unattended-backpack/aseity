from snark_lib import *

# The Brainfuck machine's step function: `bf_leaf` proves that the machine went, in a number of micro-steps, from
# one configuration to another. It is `crates/machine/src/lib.rs`, micro-step for micro-step; where they differ,
# this file is wrong. It has no `main`: it is the leaf of a larger guest, and every name it defines at the top
# level starts with `bf_` or `BF_`. Its constants come before its functions, as the language wants: a guest that
# takes this file in takes the constants in above its own functions.
#
# A configuration is sixteen cells, the eight words of `Config::words`: the tape's root, the output's
# accumulator, the roots of the message's program and input, the inbox's accumulator (two cells each), then the
# six counters, a cell each, as powers of GEN: the data pointer, the instruction pointer, the mode, the nesting
# depth of a walk, the input cursor and the micro-steps the message has left.
#
# Counters without integers. A counter `n` is the cell `GEN ** n`, in the 64-bit subfield, whose units GEN
# generates: `GEN ** a == GEN ** b` only if `a == b` below 2^64 - 1, so equality of the cells is equality of the
# numbers. Plus one is `* GEN`. Minus one is `/ GEN`, one `MUL` whose quotient is the only word that times GEN
# gives the counter, and it is taken only where the counter is known not to be zero: after a test (`== 1`, as
# `GEN ** 0` is 1), or by what the configuration promises (below). The data pointer wraps at 2^15 by a test on
# each side: up from `GEN ** 32767` gives `GEN ** 32768`, which is replaced by 1, and down from 1 gives
# `GEN ** 32767`. A cell's value wraps at 256 the same way. The budget is the constant `GEN ** 65536`, set when a
# message is consumed and divided by GEN each micro-step after; the message is spent when it reaches 1.
#
# What a configuration promises: the mode is one of the four; the data pointer, the instruction pointer, the
# depth and the cursor are below 2^15; at most 65,536 micro-steps are left, and at least one unless the machine is
# idle; the depth is at least one while the machine walks to a bracket. `bf_check` holds the configuration before
# to it. A micro-step keeps the mode, the data pointer, the micro-steps left and the depth's floor whatever the
# message, which is all the code below leans on (the dispatch on the mode, the three divisions by GEN that follow
# no test). It keeps the rest for a message the inbox built, whose program ends and whose input ends within
# their trees; with any other the machine may run its instruction pointer or its cursor off a tree, where no
# climb opens a leaf and the leaf proves nothing.
#
# Every hinted value is pinned, and by what:
#   - `bf_steps`, the number of micro-steps: a range check, below 2^BF_MAX_STEPS_LOG.
#   - `bf_config`, the configuration before: its hash, which `bf_leaf` writes out, and the range checks of
#     `bf_check`.
#   - `bf_op`, the opcode under the instruction pointer: a range check, below 10, and a climb from the
#     instruction pointer to the program's root in the configuration.
#   - `bf_cell`, the cell under the data pointer: a climb from the data pointer to the tape's root in the
#     configuration.
#   - `bf_byte`, the input's leaf under the cursor: a climb from the cursor to the input's root in the
#     configuration.
#   - `bf_path`, a leaf's siblings: the climb they are used in, which must reach the root above.
#   - the bits of a climb's index, which the prover's machine computes (`hint_decompose_bits_exponent`): each is
#     0 or 1, and together they spell the counter the climb is from, which also puts it below 2^15.
#   - `bf_len`, a stream's length: a range check, below 2^15; its bits, which the prover's machine computes
#     and which must spell it; and the stream's digest, which holds the length.
#   - `bf_chunks`, the chunks a stream is hashed in: a range check, and the one count whose chunks hold the
#     length and no whole chunk more.
#   - `bf_block`, a chunk's seventeen cells: the stream's digest, the hash of every chunk and the length. The
#     digests of a message's two streams are hashed into the inbox's accumulator, which `bf_leaf` writes out
#     beside the hash of the configuration after: whoever checks the statement must find that accumulator among
#     the inbox's own. Until then the chunks are only what the prover said.
#   - the sixteen bytes of a chunk's cell, which the prover's machine computes (`hint_windows_exponent`): each
#     is range-checked below 256, and together they spell the cell.
#
# A consumed message's trees are built here, from those bytes: every node read is one written here, every leaf
# a byte's by the table, so the roots a configuration takes from `bf_consume` are roots of the bytes hashed. A
# leaf nevertheless starts from a configuration the prover gives, whose roots are whatever its hash holds, so
# nothing below trusts a leaf for being under them: the opcode is range-checked at every fetch, and no `match`
# is taken on a value that a climb alone vouches for.

BF_DEPTH = 15
# The leaves of every tree: the tape's cells.
BF_LEAVES = 2 ** BF_DEPTH
# The micro-steps a message may take.
BF_BUDGET = 65536
# One more: the range of the micro-steps left.
BF_LEFT = BF_BUDGET + 1
# A leaf proves fewer than 2^BF_MAX_STEPS_LOG micro-steps.
BF_MAX_STEPS_LOG = 17
BF_MAX_STEPS = 2 ** BF_MAX_STEPS_LOG
# The cells of a configuration, and where each word starts.
BF_CELLS = 16
BF_TAPE = 0
BF_OUTPUT = 2
BF_PROGRAM = 4
BF_INPUT = 6
BF_INBOX = 8
BF_DP = 10
BF_IP = 11
BF_MODE = 12
BF_NEST = 13
BF_CURSOR = 14
BF_STEPS = 15
# The opcodes a program's leaves hold, each as `GEN ** opcode`: `>` 0, `<` 1, `+` 2, `-` 3, `.` 4, `,` 5, `[` 6,
# `]` 7, any other byte 8, past the end 9.
BF_OPCODES = 10
# A cell holds a byte.
BF_TOP = 255
# A stream is hashed in chunks of seventeen cells, two blocks of Keccak-256, 272 bytes.
BF_CHUNK_CELLS = 17
BF_CHUNK = 16 * BF_CHUNK_CELLS
# The most chunks a stream has, and one more: the range of the count.
BF_CHUNKS = (BF_LEAVES - 1 + BF_CHUNK - 1) // BF_CHUNK + 1
# A sponge's state.
BF_STATE = 13
# The byte values, and the tables by byte: its bits as a word, its program leaf, its input leaf.
BF_BYTES = 256
BF_TABLES = 3 * BF_BYTES
# A private message's hidden state (guests/private.py): its sixteen cells, the message's first digest and its
# residue's root, a blind, then this tag, "bf/hiddn".
BF_TAG_HIDDEN = 7954593245725419106
BF_HIDDEN = 23
# On the standard (guests/standard.py): the kind cell of a message posted as an entry, kind 1, and the machine's rules,
# epochs of 2^10 seconds and an expiry at most 8 epochs past the latest batch end. Brainfuck is repeatable.
BF_KIND_MESSAGE = 1329227995784915872903807060280344576
BF_EPOCH_LOG = 10
BF_LIFE = 8


# The root a leaf climbs to. `index` is the leaf's place as a power of GEN, and `sib` holds its siblings, the
# lowest first, two cells each. This is `climb` of `formats.py`, a level at a time with no loop: the same checks
# on the same values, its buffers in the frame.
def bf_climb(leaf: StackBuf(2), index, sib):
    bits = StackBuf(BF_DEPTH)
    hint_decompose_bits_exponent(bits, index, BF_DEPTH)
    node = StackBuf(2 * BF_DEPTH + 2)
    node[0] = leaf[0]
    node[1] = leaf[1]
    # place[k] is the power of GEN the first k bits spell.
    place = StackBuf(BF_DEPTH + 1)
    place[0] = 1
    for k in unroll(0, BF_DEPTH):
        b = bits[k]
        assert b * b == b
        n0 = node[2 * k]
        n1 = node[2 * k + 1]
        s0 = sib[GEN ** (2 * k)]
        s1 = sib[GEN ** (2 * k + 1)]
        # With the bit set the node is the right child: the two change places.
        d0 = b * (n0 + s0)
        d1 = b * (n1 + s1)
        l0 = n0 + d0
        l1 = n1 + d1
        r0 = s0 + d0
        r1 = s1 + d1
        keccak([l0, l1], [r0, r1], node[2 * k + 2:2 * k + 4])
        place[k + 1] = place[k] * (1 + b * (GEN ** (2 ** k) + 1))
    # The bits are the index's: they spell its power of GEN.
    assert place[BF_DEPTH] == index
    root = StackBuf(2)
    root[0] = node[2 * BF_DEPTH]
    root[1] = node[2 * BF_DEPTH + 1]
    return root


# A leaf read: with the siblings the prover gives, `leaf` at `index` climbs to the root whose two cells are at
# `root`. Returns the siblings, for a write to climb again.
def bf_open(leaf: StackBuf(2), index, root):
    sib = HeapBuf(2 * BF_DEPTH)
    hint_witness(sib[0:2 * BF_DEPTH], "bf_path")
    top = bf_climb(leaf, index, sib)
    assert top[0] == root[1]
    assert top[1] == root[GEN]
    return sib


# The opcode under the instruction pointer, a power of GEN below `GEN ** 10`. The range check is what lets a
# `match` be taken on it: the program's root may be one a prover made up (see `bf_message` above), and a climb
# to such a root says nothing of the leaf.
def bf_fetch(cfg):
    code = hint_witness("bf_op")
    assert log(code) < BF_OPCODES
    leaf = [code, 0]
    bf_open(leaf, cfg[GEN ** BF_IP], cfg * GEN ** BF_PROGRAM)
    return code


# The cell under the data pointer, as its leaf's first cell (`GEN ** value`), and its siblings.
def bf_cell(cfg):
    value = hint_witness("bf_cell")
    leaf = [value, 0]
    sib = bf_open(leaf, cfg[GEN ** BF_DP], cfg)
    return value, sib


# The tape's root once the cell under the data pointer holds `value`: the climb of the new leaf along the
# siblings the old one was read with.
def bf_store(cfg, sib, value):
    leaf = [value, 0]
    top = bf_climb(leaf, cfg[GEN ** BF_DP], sib)
    return top


# The opcodes of a running machine. Each returns what the micro-step makes of the tape's root, the output's
# accumulator, the data pointer, the instruction pointer, the mode (before the budget is counted), the depth
# and the cursor: nine cells, in that order.

# `>`: the next cell, the first after the last.
def bf_right(cfg):
    up = cfg[GEN ** BF_DP] * GEN
    dp = StackBuf(1)
    if up == GEN ** BF_LEAVES:
        dp[0] = 1
    else:
        dp[0] = up
    return cfg[1], cfg[GEN], cfg[GEN ** 2], cfg[GEN ** 3], dp[0], cfg[GEN ** BF_IP] * GEN, 1, cfg[GEN ** BF_NEST], cfg[GEN ** BF_CURSOR]


# `<`: the cell before, the last before the first.
def bf_left(cfg):
    at = cfg[GEN ** BF_DP]
    dp = StackBuf(1)
    if at == 1:
        dp[0] = GEN ** (BF_LEAVES - 1)
    else:
        dp[0] = at / GEN
    return cfg[1], cfg[GEN], cfg[GEN ** 2], cfg[GEN ** 3], dp[0], cfg[GEN ** BF_IP] * GEN, 1, cfg[GEN ** BF_NEST], cfg[GEN ** BF_CURSOR]


# `+` (way 2) and `-` (way 3): the cell, one more or one less, modulo 256.
def bf_add(cfg, way: Const):
    value, sib = bf_cell(cfg)
    turned = StackBuf(1)
    if way == 2:
        if value == GEN ** BF_TOP:
            turned[0] = 1
        else:
            turned[0] = value * GEN
    else:
        if value == 1:
            turned[0] = GEN ** BF_TOP
        else:
            turned[0] = value / GEN
    tape = bf_store(cfg, sib, turned[0])
    return tape[0], tape[1], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** BF_DP], cfg[GEN ** BF_IP] * GEN, 1, cfg[GEN ** BF_NEST], cfg[GEN ** BF_CURSOR]


# `.`: the cell's word is hashed into the output's accumulator.
def bf_put(cfg):
    value, sib = bf_cell(cfg)
    acc = StackBuf(2)
    keccak(cfg[BF_OUTPUT:BF_OUTPUT + 2], [value, 0], acc)
    return cfg[1], cfg[GEN], acc[0], acc[1], cfg[GEN ** BF_DP], cfg[GEN ** BF_IP] * GEN, 1, cfg[GEN ** BF_NEST], cfg[GEN ** BF_CURSOR]


# `,`: the input's leaf under the cursor is written to the cell, and the cursor moves on. Past the input's last
# byte the leaf is the zero word, which is no byte's: the cell is set to zero and the cursor stays.
def bf_get(cfg):
    byte = hint_witness("bf_byte")
    leaf = [byte, 0]
    bf_open(leaf, cfg[GEN ** BF_CURSOR], cfg * GEN ** BF_INPUT)
    # The word written, then the cursor after.
    read = StackBuf(2)
    if byte == 0:
        read[0] = 1
        read[1] = cfg[GEN ** BF_CURSOR]
    else:
        read[0] = byte
        read[1] = cfg[GEN ** BF_CURSOR] * GEN
    value, sib = bf_cell(cfg)
    tape = bf_store(cfg, sib, read[0])
    return tape[0], tape[1], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** BF_DP], cfg[GEN ** BF_IP] * GEN, 1, cfg[GEN ** BF_NEST], read[1]


# `[`: on a cell that is zero, walk forward to its partner, one bracket deep.
def bf_loop(cfg):
    value, sib = bf_cell(cfg)
    # The mode, then the depth.
    moved = StackBuf(2)
    if value == 1:
        moved[0] = GEN
        moved[1] = GEN
    else:
        moved[0] = 1
        moved[1] = cfg[GEN ** BF_NEST]
    return cfg[1], cfg[GEN], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** BF_DP], cfg[GEN ** BF_IP] * GEN, moved[0], moved[1], cfg[GEN ** BF_CURSOR]


# `]`: on a cell that is not zero, walk back to its partner, one bracket deep, starting with the opcode before.
# At the program's first opcode there is none, and the message ends.
def bf_again(cfg):
    value, sib = bf_cell(cfg)
    ip = cfg[GEN ** BF_IP]
    # The instruction pointer, the mode, the depth.
    moved = StackBuf(3)
    if value == 1:
        moved[0] = ip * GEN
        moved[1] = 1
        moved[2] = cfg[GEN ** BF_NEST]
    else:
        moved[2] = GEN
        if ip == 1:
            moved[0] = 1
            moved[1] = GEN ** 3
        else:
            moved[0] = ip / GEN
            moved[1] = GEN ** 2
    return cfg[1], cfg[GEN], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** BF_DP], moved[0], moved[1], moved[2], cfg[GEN ** BF_CURSOR]


# Any other byte: the next opcode.
def bf_nop(cfg):
    return cfg[1], cfg[GEN], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** BF_DP], cfg[GEN ** BF_IP] * GEN, 1, cfg[GEN ** BF_NEST], cfg[GEN ** BF_CURSOR]


# Past the program's last byte: the message ends where it stands.
def bf_halt(cfg):
    return cfg[1], cfg[GEN], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** BF_DP], cfg[GEN ** BF_IP], GEN ** 3, cfg[GEN ** BF_NEST], cfg[GEN ** BF_CURSOR]


# The opcodes of a machine walking to a bracket's partner. Each returns the instruction pointer, the mode (before
# the budget is counted) and the depth: a walk changes nothing else.

# Walking forward, an opcode that is no bracket: the next one.
def bf_pass(cfg):
    return cfg[GEN ** BF_IP] * GEN, GEN, cfg[GEN ** BF_NEST]


# Walking forward, `[`: one bracket deeper.
def bf_pass_open(cfg):
    return cfg[GEN ** BF_IP] * GEN, GEN, cfg[GEN ** BF_NEST] * GEN


# Walking forward, `]`: one bracket less deep, and at none the partner: the machine runs on from the opcode
# after it. The depth is not zero while walking, so it has a predecessor.
def bf_pass_close(cfg):
    nest = cfg[GEN ** BF_NEST] / GEN
    mode = StackBuf(1)
    if nest == 1:
        mode[0] = 1
    else:
        mode[0] = GEN
    return cfg[GEN ** BF_IP] * GEN, mode[0], nest


# Walking forward, the end of the program: the `[` had no partner.
def bf_pass_end(cfg):
    return cfg[GEN ** BF_IP], GEN ** 3, cfg[GEN ** BF_NEST]


# One opcode back, at depth `nest`. At the program's first opcode there is none: the `]` had no partner.
def bf_back(cfg, nest):
    ip = cfg[GEN ** BF_IP]
    # The instruction pointer, then the mode.
    moved = StackBuf(2)
    if ip == 1:
        moved[0] = 1
        moved[1] = GEN ** 3
    else:
        moved[0] = ip / GEN
        moved[1] = GEN ** 2
    return moved[0], moved[1], nest


# Walking back, an opcode that is no bracket: the one before.
def bf_return(cfg):
    ip, mode, nest = bf_back(cfg, cfg[GEN ** BF_NEST])
    return ip, mode, nest


# Walking back, `]`: one bracket deeper.
def bf_return_close(cfg):
    ip, mode, nest = bf_back(cfg, cfg[GEN ** BF_NEST] * GEN)
    return ip, mode, nest


# Walking back, `[`: one bracket less deep, and at none the partner: the machine runs on from the opcode after
# it, as the cell is not zero. The depth is not zero while walking, so it has a predecessor.
def bf_return_open(cfg):
    nest = cfg[GEN ** BF_NEST] / GEN
    # The instruction pointer, then the mode.
    moved = StackBuf(2)
    if nest == 1:
        moved[0] = cfg[GEN ** BF_IP] * GEN
        moved[1] = 1
    else:
        ip, mode, same = bf_back(cfg, nest)
        moved[0] = ip
        moved[1] = mode
    return moved[0], moved[1], nest


# The configuration after a micro-step of a message: every one of its sixteen cells is written here, and nowhere
# else. The message's roots and the inbox's accumulator stay; one micro-step fewer is left, and with none left
# the message is spent, whatever the mode was to be.
def bf_next(cfg, nxt, tape0, tape1, out0, out1, dp, ip, mode, nest, cursor):
    nxt[1] = tape0
    nxt[GEN] = tape1
    nxt[GEN ** 2] = out0
    nxt[GEN ** 3] = out1
    for k in unroll(BF_PROGRAM, BF_DP):
        nxt[GEN ** k] = cfg[GEN ** k]
    nxt[GEN ** BF_DP] = dp
    nxt[GEN ** BF_IP] = ip
    nxt[GEN ** BF_NEST] = nest
    nxt[GEN ** BF_CURSOR] = cursor
    # A machine that is not idle has a micro-step left.
    left = cfg[GEN ** BF_STEPS] / GEN
    nxt[GEN ** BF_STEPS] = left
    if left == 1:
        nxt[GEN ** BF_MODE] = GEN ** 3
    else:
        nxt[GEN ** BF_MODE] = mode
    return


# A micro-step of a running machine: the opcode under the instruction pointer, executed.
def bf_run(cfg, nxt):
    code = bf_fetch(cfg)
    tape0, tape1, out0, out1, dp, ip, mode, nest, cursor = match(log(code), range(0, 1), lambda k: bf_right(cfg), range(1, 2), lambda k: bf_left(cfg), range(2, 4), lambda k: bf_add(cfg, k), range(4, 5), lambda k: bf_put(cfg), range(5, 6), lambda k: bf_get(cfg), range(6, 7), lambda k: bf_loop(cfg), range(7, 8), lambda k: bf_again(cfg), range(8, 9), lambda k: bf_nop(cfg), range(9, 10), lambda k: bf_halt(cfg))
    bf_next(cfg, nxt, tape0, tape1, out0, out1, dp, ip, mode, nest, cursor)
    return 1


# A micro-step of a machine walking forward to the `]` that matches a `[`.
def bf_forward(cfg, nxt):
    code = bf_fetch(cfg)
    ip, mode, nest = match(log(code), range(0, 6), lambda k: bf_pass(cfg), range(6, 7), lambda k: bf_pass_open(cfg), range(7, 8), lambda k: bf_pass_close(cfg), range(8, 9), lambda k: bf_pass(cfg), range(9, 10), lambda k: bf_pass_end(cfg))
    bf_next(cfg, nxt, cfg[1], cfg[GEN], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** BF_DP], ip, mode, nest, cfg[GEN ** BF_CURSOR])
    return 1


# A micro-step of a machine walking back to the `[` that matches a `]`.
def bf_backward(cfg, nxt):
    code = bf_fetch(cfg)
    ip, mode, nest = match(log(code), range(0, 6), lambda k: bf_return(cfg), range(6, 7), lambda k: bf_return_open(cfg), range(7, 8), lambda k: bf_return_close(cfg), range(8, 10), lambda k: bf_return(cfg))
    bf_next(cfg, nxt, cfg[1], cfg[GEN], cfg[GEN ** 2], cfg[GEN ** 3], cfg[GEN ** BF_DP], ip, mode, nest, cfg[GEN ** BF_CURSOR])
    return 1


# The tables a stream is decoded by, each indexed by a byte `n` as `GEN ** n`: at `n`, the word whose bits are
# `n`'s; at `BF_BYTES + n`, the first cell of the program leaf of the byte `n` (`opcode` of `lib.rs`); at
# `2 * BF_BYTES + n`, the first cell of its input leaf.
def bf_tables():
    tab = HeapBuf(BF_TABLES)
    for n in unroll(0, BF_BYTES):
        tab[GEN ** n] = const(n)
    for n in unroll(0, BF_BYTES):
        if const(n == 62):
            tab[GEN ** (BF_BYTES + n)] = GEN ** 0
        elif const(n == 60):
            tab[GEN ** (BF_BYTES + n)] = GEN ** 1
        elif const(n == 43):
            tab[GEN ** (BF_BYTES + n)] = GEN ** 2
        elif const(n == 45):
            tab[GEN ** (BF_BYTES + n)] = GEN ** 3
        elif const(n == 46):
            tab[GEN ** (BF_BYTES + n)] = GEN ** 4
        elif const(n == 44):
            tab[GEN ** (BF_BYTES + n)] = GEN ** 5
        elif const(n == 91):
            tab[GEN ** (BF_BYTES + n)] = GEN ** 6
        elif const(n == 93):
            tab[GEN ** (BF_BYTES + n)] = GEN ** 7
        else:
            tab[GEN ** (BF_BYTES + n)] = GEN ** 8
    for n in unroll(0, BF_BYTES):
        tab[GEN ** (2 * BF_BYTES + n)] = GEN ** n
    return tab


# A stream's length, which the prover gives as `GEN ** length`, in the three forms the load needs. Into
# `counts`, sixteen cells: entry k is `GEN ** n_k`, with n_k the nodes the stream's tree has at height k that
# are over a byte, the length divided by 2^k and rounded up. Returns the length as a word's bits, and its
# lowest bit.
def bf_length(lenp, counts):
    assert log(lenp) < BF_LEAVES
    lbits = StackBuf(BF_DEPTH)
    hint_decompose_bits_exponent(lbits, lenp, BF_DEPTH)
    # halves[k] is GEN ** (length >> k), from the top down; any[k] is 1 if a bit below k is set.
    halves = StackBuf(BF_DEPTH + 1)
    halves[BF_DEPTH] = 1
    word = 0
    for j in unroll(0, BF_DEPTH):
        k = BF_DEPTH - 1 - j
        b = lbits[k]
        assert b * b == b
        up = halves[k + 1]
        halves[k] = up * up * (1 + b * (GEN + 1))
        word += b * const(2 ** k)
    # The bits are the length's: they spell its power of GEN.
    assert halves[0] == lenp
    any = StackBuf(BF_DEPTH + 1)
    any[0] = 0
    for k in unroll(0, BF_DEPTH):
        b = lbits[k]
        a = any[k]
        any[k + 1] = a + b + a * b
    for k in unroll(0, BF_DEPTH + 1):
        counts[GEN ** k] = halves[k] * (1 + any[k] * (GEN + 1))
    return word, lbits[0]


# The digest of a stream of `chunks` chunks at `data` whose length is `word`: `flat` of `lib.rs`. The chunks
# are the prover's word until the digest is the inbox's.
def bf_digest(data, chunks, word):
    chain = HeapBuf((chunks * GEN) ** BF_STATE)
    for k in unroll(0, BF_STATE):
        chain[GEN ** k] = 0
    for i in mul_range(1, chunks):
        st = chain * i ** BF_STATE
        nxt = st * GEN ** BF_STATE
        blk = data * i ** BF_CHUNK_CELLS
        hint_witness(blk[0:BF_CHUNK_CELLS], "bf_block")
        keccak_cells(blk[0:BF_CHUNK_CELLS], nxt[0:BF_STATE], state=st[0:BF_STATE], final=0)
    last = chain * chunks ** BF_STATE
    digest = StackBuf(2)
    keccak_cells([word, 0], digest, state=last[0:BF_STATE])
    return digest[0], digest[1]


# The bytes of the `cells` cells at `data`, each as the first cell of its leaf by the table `leaves`, into
# `raw`, a cell a byte. A cell's sixteen bytes are range-checked and must spell the cell: byte j weighs the
# word whose only bit is bit 8j, read as an integer (`const`), which past the eighth byte is in the high limb.
def bf_decode(data, cells, tab, leaves, raw):
    for c in mul_range(1, cells):
        cell = data[c]
        wins = StackBuf(16)
        hint_windows_exponent(wins, cell, 0, 8, 16, 0)
        spelled = 0
        out = raw * c ** 16
        for j in unroll(0, 16):
            w = wins[j]
            assert log(w) < BF_BYTES
            spelled += tab[w] * const(2 ** (8 * j))
            out[GEN ** j] = leaves[w]
        assert spelled == cell
    return


# One level of a stream's tree: the `count` nodes over the pairs of the nodes at `below`, then one more, the
# padding `(u0, u1)` of this height, which the level above pairs with the last node if they are odd. The level
# below was left the same way, so every node read here was written.
def bf_level(below, count, u0, u1):
    level = HeapBuf(count ** 2 * GEN ** 2)
    for i in mul_range(1, count):
        src = below * i ** 4
        dst = level * i ** 2
        keccak(src[0:2], src[2:4], dst[0:2])
    end = level * count ** 2
    end[1] = u0
    end[GEN] = u1
    return level


# The lowest level of a stream's tree, over the leaves themselves: the bytes at `raw`, a cell each, of which
# `counts[0]` are the stream's. A last byte with no partner is paired with the padding leaf `(pad, 0)`.
def bf_leaves(raw, counts, odd, pad, u0, u1):
    lenp = counts[1]
    count = counts[GEN]
    level = HeapBuf(count ** 2 * GEN ** 2)
    # The whole pairs: half the length, rounded down.
    pairs = StackBuf(1)
    if odd == 1:
        pairs[0] = count / GEN
        last = raw[lenp / GEN]
        dst = level * pairs[0] ** 2
        keccak([last, 0], [pad, 0], dst[0:2])
    else:
        pairs[0] = count
    for i in mul_range(1, pairs[0]):
        src = raw * i ** 2
        dst = level * i ** 2
        keccak([src[1], 0], [src[GEN], 0], dst[0:2])
    end = level * count ** 2
    end[1] = u0
    end[GEN] = u1
    return level


# A stream of a message consumed: its digest, as the inbox hashes it, and the root of its tree, as the machine
# reads it. `leaves` is the table of its leaves by byte, and `(pad, 0)` its padding leaf. The prover gives the
# length, the count of chunks and the chunks; the digest holds the chunks and the length, the count is the one
# the length allows, and the tree is built from the chunks' first `length` bytes and from nothing else.
def bf_load(tab, leaves, pad):
    lenp = hint_witness("bf_len")
    chunks = hint_witness("bf_chunks")
    assert log(chunks) < BF_CHUNKS
    counts = HeapBuf(BF_DEPTH + 1)
    data = HeapBuf(chunks ** BF_CHUNK_CELLS)
    raw = HeapBuf(chunks ** BF_CHUNK)
    word, odd = bf_length(lenp, counts)
    # The chunks hold the length, and the last of them some of it: 272 * chunks - length is below 272.
    c16 = chunks
    for k in unroll(0, 4):
        c16 = c16 * c16
    c256 = c16
    for k in unroll(0, 4):
        c256 = c256 * c256
    spare = c256 * c16 / lenp
    assert log(spare) < BF_CHUNK
    d0, d1 = bf_digest(data, chunks, word)
    bf_decode(data, chunks ** BF_CHUNK_CELLS, tab, leaves, raw)
    # The padding of every height: a tree of nothing but the padding leaf.
    pads = StackBuf(2 * BF_DEPTH + 2)
    pads[0] = pad
    pads[1] = 0
    for k in unroll(0, BF_DEPTH):
        keccak(pads[2 * k:2 * k + 2], pads[2 * k:2 * k + 2], pads[2 * k + 2:2 * k + 4])
    level = bf_leaves(raw, counts, odd, pad, pads[2], pads[3])
    for k in unroll(2, BF_DEPTH + 1):
        level = bf_level(level, counts[GEN ** k], pads[2 * k], pads[2 * k + 1])
    return d0, d1, level[1], level[GEN]


# A micro-step of an idle machine: the next message is consumed. Its two streams are loaded (`bf_load`): the
# hash of their digests is chained into the inbox's accumulator, and their trees' roots are the message's. The
# tape and the output stay, the message starts at cell zero and at its first opcode with nothing read, and with
# its whole budget. Every one of the sixteen cells is written here.
def bf_consume(cfg, nxt):
    tab = bf_tables()
    pd0, pd1, pr0, pr1 = bf_load(tab, tab * GEN ** BF_BYTES, GEN ** 9)
    id0, id1, ir0, ir1 = bf_load(tab, tab * GEN ** (2 * BF_BYTES), 0)
    commitment = StackBuf(2)
    keccak([pd0, pd1], [id0, id1], commitment)
    keccak(cfg[BF_INBOX:BF_INBOX + 2], commitment, nxt[BF_INBOX:BF_INBOX + 2])
    for k in unroll(BF_TAPE, BF_PROGRAM):
        nxt[GEN ** k] = cfg[GEN ** k]
    nxt[GEN ** BF_PROGRAM] = pr0
    nxt[GEN ** (BF_PROGRAM + 1)] = pr1
    nxt[GEN ** BF_INPUT] = ir0
    nxt[GEN ** (BF_INPUT + 1)] = ir1
    nxt[GEN ** BF_DP] = 1
    nxt[GEN ** BF_IP] = 1
    nxt[GEN ** BF_MODE] = 1
    nxt[GEN ** BF_NEST] = 1
    nxt[GEN ** BF_CURSOR] = 1
    nxt[GEN ** BF_STEPS] = GEN ** BF_BUDGET
    return 1


# One micro-step, from the configuration at `cfg` to the one at `nxt`. The mode is one of the four: `bf_check`
# saw to the first, and every other was written by `bf_next` or `bf_consume`.
def bf_step(cfg, nxt):
    done = match(log(cfg[GEN ** BF_MODE]), range(0, 1), lambda m: bf_run(cfg, nxt), range(1, 2), lambda m: bf_forward(cfg, nxt), range(2, 3), lambda m: bf_backward(cfg, nxt), range(3, 4), lambda m: bf_consume(cfg, nxt))
    return


# What a configuration promises, checked of the one the prover gives: see the head of this file.
def bf_check(cfg):
    mode = cfg[GEN ** BF_MODE]
    assert log(mode) < 4
    dp = cfg[GEN ** BF_DP]
    assert log(dp) < BF_LEAVES
    ip = cfg[GEN ** BF_IP]
    assert log(ip) < BF_LEAVES
    nest = cfg[GEN ** BF_NEST]
    assert log(nest) < BF_LEAVES
    cursor = cfg[GEN ** BF_CURSOR]
    assert log(cursor) < BF_LEAVES
    left = cfg[GEN ** BF_STEPS]
    assert log(left) < BF_LEFT
    if mode != GEN ** 3:
        assert left != 1
    if mode == GEN:
        assert nest != 1
    if mode == GEN ** 2:
        assert nest != 1
    return


# The hash of the configuration at `cfg`, into the two cells at `out`: the root of the tree of its eight words.
def bf_hash(cfg, out):
    h01 = StackBuf(2)
    keccak(cfg[0:2], cfg[2:4], h01)
    h23 = StackBuf(2)
    keccak(cfg[4:6], cfg[6:8], h23)
    h45 = StackBuf(2)
    keccak(cfg[8:10], cfg[10:12], h45)
    h67 = StackBuf(2)
    keccak(cfg[12:14], cfg[14:16], h67)
    h03 = StackBuf(2)
    keccak(h01, h23, h03)
    h47 = StackBuf(2)
    keccak(h45, h67, h47)
    keccak(h03, h47, out[0:2])
    return


# The machine goes, in the number of micro-steps the prover gives, from the configuration the prover gives to
# another. Into `out`, six cells the caller owns: the hash of the configuration before (cells 0 and 1), the hash
# of the configuration after (2 and 3), and the inbox's accumulator in the configuration after (4 and 5).
def bf_leaf(out):
    count = hint_witness("bf_steps")
    assert log(count) < BF_MAX_STEPS
    # Every configuration passed through, sixteen cells each: one more than the micro-steps.
    run = HeapBuf(count ** BF_CELLS * GEN ** BF_CELLS)
    hint_witness(run[0:BF_CELLS], "bf_config")
    bf_check(run)
    bf_hash(run, out)
    for i in mul_range(1, count):
        cfg = run * i ** BF_CELLS
        bf_step(cfg, cfg * GEN ** BF_CELLS)
    last = run * count ** BF_CELLS
    bf_hash(last, out * GEN ** 2)
    out[GEN ** 4] = last[GEN ** BF_INBOX]
    out[GEN ** 5] = last[GEN ** (BF_INBOX + 1)]
    return
