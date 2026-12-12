# Private messages: Brainfuck's witnessed entry, run in segments (the standard's `as_running` and `as_segment`),
# appended to the step function and before its entry on the standard (guests/standard.py).
#
# A private message's program and input are its poster's: no one else sees them. Its first stream is public, and is
# its residue: the bytes of the tape the run leaves, from cell zero to the last that is not zero. The machine's next
# configuration follows from the one before and the residue alone, so anyone who follows the chain can drive the
# machine after it. What the program output stays its poster's too: a private message leaves the machine's output
# as it found it.
#
# A segment is one leaf naming a claim (`bf_segment`) and one zero-knowledge proof of this program making it
# (`app_proof`). The first takes the message: its leaf loads the residue, which the standard folds into the inbox as a
# witnessed entry, and its proof loads the program and the input from the poster's bytes, from the configuration the
# machine stood at, which must be idle. Each runs micro-steps of the message, none a consume. Between two segments the
# kind's word is a running word, its hidden state the run's configuration with the first digest and the residue's
# root, so no segment of another message continues it. The last ends idle on the residue's tape, and stands the
# machine at the configuration of that tape with the output, the inbox word and the counters of the one before, and
# the program and the input zero. Every segment but the last says it ends partway through the run, so its span is one
# no settlement takes (crates/hub/guests/app_claim_main.py): a run settles whole or not at all.


# The commitment to a private run's state at `s`, its first digest `(f0, f1)` and residue root `(r0, r1)`, blinded.
def bf_hidden(s, f0, f1, r0, r1):
    blind = StackBuf(2)
    hint_witness(blind, "bf_blind")
    c = StackBuf(BF_HIDDEN)
    for k in unroll(0, BF_CELLS):
        c[k] = s[GEN ** k]
    c[16] = f0
    c[17] = f1
    c[18] = r0
    c[19] = r1
    c[20] = blind[0]
    c[21] = blind[1]
    c[22] = BF_TAG_HIDDEN
    h = StackBuf(2)
    keccak_cells(c, h)
    return h[0], h[1]


# One micro-step of a private message: `bf_step` of a machine running a message, which never consumes one.
def bf_private_step(cfg, nxt):
    mode = cfg[GEN ** BF_MODE]
    assert mode != GEN ** 3
    done = match(log(mode), range(0, 1), lambda m: bf_run(cfg, nxt), range(1, 2), lambda m: bf_forward(cfg, nxt), range(2, 3), lambda m: bf_backward(cfg, nxt))
    return


# The first segment's proof takes the message at the idle configuration `pub`: `bf_consume`, the program and the
# input loaded from the poster's bytes, into `nxt`, with the inbox word as it was (the standard's inbox took it).
def bf_private_take(pub, nxt):
    bf_check(pub)
    assert pub[GEN ** BF_MODE] == GEN ** 3
    tab = bf_tables()
    pd0, pd1, pr0, pr1 = bf_load(tab, tab * GEN ** BF_BYTES, GEN ** 9)
    id0, id1, ir0, ir1 = bf_load(tab, tab * GEN ** (2 * BF_BYTES), 0)
    for k in unroll(BF_TAPE, BF_PROGRAM):
        nxt[GEN ** k] = pub[GEN ** k]
    nxt[GEN ** BF_PROGRAM] = pr0
    nxt[GEN ** (BF_PROGRAM + 1)] = pr1
    nxt[GEN ** BF_INPUT] = ir0
    nxt[GEN ** (BF_INPUT + 1)] = ir1
    nxt[GEN ** BF_INBOX] = pub[GEN ** BF_INBOX]
    nxt[GEN ** (BF_INBOX + 1)] = pub[GEN ** (BF_INBOX + 1)]
    nxt[GEN ** BF_DP] = 1
    nxt[GEN ** BF_IP] = 1
    nxt[GEN ** BF_MODE] = 1
    nxt[GEN ** BF_NEST] = 1
    nxt[GEN ** BF_CURSOR] = 1
    nxt[GEN ** BF_STEPS] = GEN ** BF_BUDGET
    return


# A later segment's proof opens the running word it starts from: the run's state, hinted into `run`, under the public
# word `pw`. Returns the running word.
def bf_private_open(run, pw, f0, f1, r0, r1):
    hint_witness(run[0:BF_CELLS], "bf_state")
    bf_check(run)
    h0, h1 = bf_hidden(run, f0, f1, r0, r1)
    w0, w1 = as_running(pw[GEN ** 0], pw[GEN ** 1], h0, h1)
    return w0, w1


# A segment that does not end the message seals the state at `end` under the public word `pw`.
def bf_private_seal(end, pw, f0, f1, r0, r1):
    h0, h1 = bf_hidden(end, f0, f1, r0, r1)
    w0, w1 = as_running(pw[GEN ** 0], pw[GEN ** 1], h0, h1)
    return w0, w1


# The last segment's proof: the run is over, on the residue's tape. Returns the word of the configuration the machine
# stands at after: that tape, and the rest as the public configuration `pub` had it, but the message's roots and the
# counters, zero.
def bf_private_end(end, pub, r0, r1):
    assert end[GEN ** BF_MODE] == GEN ** 3
    assert end[GEN ** BF_TAPE] == r0
    assert end[GEN ** (BF_TAPE + 1)] == r1
    after = HeapBuf(BF_CELLS)
    after[GEN ** BF_TAPE] = r0
    after[GEN ** (BF_TAPE + 1)] = r1
    after[GEN ** BF_OUTPUT] = pub[GEN ** BF_OUTPUT]
    after[GEN ** (BF_OUTPUT + 1)] = pub[GEN ** (BF_OUTPUT + 1)]
    after[GEN ** BF_PROGRAM] = 0
    after[GEN ** (BF_PROGRAM + 1)] = 0
    after[GEN ** BF_INPUT] = 0
    after[GEN ** (BF_INPUT + 1)] = 0
    after[GEN ** BF_INBOX] = pub[GEN ** BF_INBOX]
    after[GEN ** (BF_INBOX + 1)] = pub[GEN ** (BF_INBOX + 1)]
    after[GEN ** BF_DP] = 1
    after[GEN ** BF_IP] = 1
    after[GEN ** BF_MODE] = GEN ** 3
    after[GEN ** BF_NEST] = 1
    after[GEN ** BF_CURSOR] = 1
    after[GEN ** BF_STEPS] = 1
    aw = HeapBuf(2)
    bf_hash(after, aw)
    return aw[GEN ** 0], aw[GEN ** 1]


# A segment's zero-knowledge proof: the claim, into `out`. Its role (whether it takes the message, whether it ends it),
# the public configuration the message was taken at, the first digest and the residue's root are hinted, and all of
# them are in the claim; the leaf that names it acts on them.
def app_proof(out, dom_0, dom_1):
    role = StackBuf(3)
    hint_witness(role, "bf_role")
    first = role[0]
    last = role[1]
    opens = role[2]
    assert first * first == first
    assert last * last == last
    # Only the segment that takes the message opens a commitment.
    assert opens * first == opens
    res = StackBuf(4)
    hint_witness(res, "bf_residue")
    count = hint_witness("bf_steps")
    assert log(count) < BF_MAX_STEPS
    pub = HeapBuf(BF_CELLS)
    pw = HeapBuf(2)
    run = HeapBuf(count ** BF_CELLS * GEN ** BF_CELLS)
    hint_witness(pub[0:BF_CELLS], "bf_public")
    bf_hash(pub, pw)
    ends = StackBuf(4)
    # The claim's first word: the message's first digest, or, for a run that opens a commitment, its hash with the
    # commitment this proof derives from the program and the input it loaded and a blind the poster knows.
    fw = StackBuf(2)
    if first == 1:
        bf_private_take(pub, run)
        ends[0] = pw[GEN ** 0]
        ends[1] = pw[GEN ** 1]
        if opens == 1:
            payload = StackBuf(2)
            keccak([run[GEN ** BF_PROGRAM], run[GEN ** (BF_PROGRAM + 1)]], [run[GEN ** BF_INPUT], run[GEN ** (BF_INPUT + 1)]], payload)
            blind = StackBuf(2)
            hint_witness(blind, "bf_open_blind")
            c0, c1 = as_commit(payload[0], payload[1], blind[0], blind[1])
            keccak([res[0], res[1]], [c0, c1], fw)
        else:
            fw[0] = res[0]
            fw[1] = res[1]
    else:
        fw[0] = res[0]
        fw[1] = res[1]
        b0, b1 = bf_private_open(run, pw, res[0], res[1], res[2], res[3])
        ends[0] = b0
        ends[1] = b1
    for i in mul_range(1, count):
        cfg = run * i ** BF_CELLS
        bf_private_step(cfg, cfg * GEN ** BF_CELLS)
    end = run * count ** BF_CELLS
    if last == 1:
        a0, a1 = bf_private_end(end, pub, res[2], res[3])
        ends[2] = a0
        ends[3] = a1
    else:
        s0, s1 = bf_private_seal(end, pw, res[0], res[1], res[2], res[3])
        ends[2] = s0
        ends[3] = s1
    as_segment(dom_0, dom_1, ends[0], ends[1], ends[2], ends[3], fw[0], fw[1], res[2], res[3], first + 2 * last + 4 * opens, out)
    return


# A segment's leaf: the kind's words before and after it, and the claim, into `out`; the ledger after into `nled`. A
# first segment loads the residue, as an input's tree padded with the zero cell's leaf, which is the tape's: its
# digest is the message's first, which the standard takes as a witnessed entry's.
def bf_segment(out, led, nled, dom_0, dom_1):
    role = StackBuf(3)
    hint_witness(role, "bf_role")
    first = role[0]
    last = role[1]
    opens = role[2]
    assert first * first == first
    assert last * last == last
    assert opens * first == opens
    ends = StackBuf(4)
    hint_witness(ends, "bf_ends")
    res = HeapBuf(4)
    if first == 1:
        bf_segment_take(led, nled, res, opens)
    else:
        hint_witness(res[0:4], "bf_residue")
        as_keep(led, nled)
    out[GEN ** 0] = ends[0]
    out[GEN ** 1] = ends[1]
    out[GEN ** 2] = ends[2]
    out[GEN ** 3] = ends[3]
    out[GEN ** 4] = 1
    as_segment(dom_0, dom_1, ends[0], ends[1], ends[2], ends[3], res[GEN ** 0], res[GEN ** 1], res[GEN ** 2], res[GEN ** 3], first + 2 * last + 4 * opens, out * GEN ** 5)
    # Partway through the run unless it ends it (one minus `last`, which is one plus it in this field).
    out[GEN ** 7] = 1 + last
    return 1


# A first segment's leaf takes the message: off the chain, a witnessed entry of the residue; through the vault, the
# queued commitment it opens (whose wei Brainfuck refunds, as it refunds every deposit) and the reveal of the
# residue, in one micro-step. `res` gets the claim's first word, the first digest or its hash with the commitment,
# and the residue's root.
def bf_segment_take(led, nled, res, opens):
    m0 = HeapBuf(AS_CELLS)
    m1 = HeapBuf(AS_CELLS)
    tab = bf_tables()
    f0, f1, r0, r1 = bf_load(tab, tab * GEN ** (2 * BF_BYTES), 1)
    if opens == 1:
        c = StackBuf(2)
        hint_witness(c, "bf_open_c")
        o0, o1, v0, v1, paid = as_open(led, m0, c[0], c[1])
        made = as_exit(m0, m1, paid, o0, o1, v0, v1)
        as_take_reveal(m1, nled, f0, f1, c[0], c[1])
        fw = StackBuf(2)
        keccak([f0, f1], [c[0], c[1]], fw)
        res[GEN ** 0] = fw[0]
        res[GEN ** 1] = fw[1]
    else:
        e, o0, o1, v0, v1, paid = as_take(led, nled, f0, f1, AS_TAG_WITNESS, 0)
        assert e == GEN ** 2
        res[GEN ** 0] = f0
        res[GEN ** 1] = f1
    res[GEN ** 2] = r0
    res[GEN ** 3] = r1
    return
