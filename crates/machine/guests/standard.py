

# Brainfuck on the machine standard (crates/aseity): what the hub's app runs, appended to the step function above
# and compiled under the hub's wrapper. The step function is unchanged; the standard's ledger rides beside each
# configuration, seven cells after its sixteen, and only consuming a message touches it.
#
# The kind's word is the root of the configuration's eight words (`bf_hash`), whose inbox word stays zero here: the
# inbox is the standard's. A message is taken as the standard takes it (`as_take`), queued or staged whole, and
# whatever wei it holds goes straight back to its account (`as_exit`): Brainfuck keeps no value. A witnessed entry
# is a private message, run in segments (guests/private.py), which a micro-step never takes.


# An idle machine takes the next message: `bf_consume`, with the inbox the standard's, the ledger going from `led`
# to `nled`.
def bf_take(cfg, nxt, led, nled):
    tab = bf_tables()
    pd0, pd1, pr0, pr1 = bf_load(tab, tab * GEN ** BF_BYTES, GEN ** 9)
    id0, id1, ir0, ir1 = bf_load(tab, tab * GEN ** (2 * BF_BYTES), 0)
    mid = HeapBuf(AS_CELLS)
    e, o0, o1, v0, v1, paid = as_take(led, mid, pd0, pd1, id0, id1)
    assert e != GEN ** 2
    # A commitment's wei goes into the escrow and a cancel cancels (their programs do nothing); any other message's
    # goes back to its account.
    special = as_wei(mid, nled, pd0, pd1, id0, id1, e, o0, o1, v0, v1, paid, paid)
    for k in unroll(BF_TAPE, BF_PROGRAM):
        nxt[GEN ** k] = cfg[GEN ** k]
    nxt[GEN ** BF_PROGRAM] = pr0
    nxt[GEN ** (BF_PROGRAM + 1)] = pr1
    nxt[GEN ** BF_INPUT] = ir0
    nxt[GEN ** (BF_INPUT + 1)] = ir1
    nxt[GEN ** BF_INBOX] = cfg[GEN ** BF_INBOX]
    nxt[GEN ** (BF_INBOX + 1)] = cfg[GEN ** (BF_INBOX + 1)]
    nxt[GEN ** BF_DP] = 1
    nxt[GEN ** BF_IP] = 1
    nxt[GEN ** BF_MODE] = 1
    nxt[GEN ** BF_NEST] = 1
    nxt[GEN ** BF_CURSOR] = 1
    nxt[GEN ** BF_STEPS] = GEN ** BF_BUDGET
    return


# One micro-step on the standard: from the row at `cfg` to the one at `nxt`, each a configuration and its ledger.
def bf_std_step(cfg, nxt):
    led = cfg * GEN ** BF_CELLS
    nled = nxt * GEN ** BF_CELLS
    mode = cfg[GEN ** BF_MODE]
    if mode == GEN ** 3:
        bf_take(cfg, nxt, led, nled)
    else:
        done = match(log(mode), range(0, 1), lambda m: bf_run(cfg, nxt), range(1, 2), lambda m: bf_forward(cfg, nxt), range(2, 3), lambda m: bf_backward(cfg, nxt))
        as_keep(led, nled)
    return


# The machine goes, in the number of micro-steps the prover gives, from the configuration the prover gives, and
# the ledger the wrapper reads, to another. Into `out` the kind's word before and after, and no claim; the ledger after
# into `nled`.
def bf_steps_leaf(out, led, nled):
    count = hint_witness("bf_steps")
    assert log(count) < BF_MAX_STEPS
    run = HeapBuf(count ** (BF_CELLS + AS_CELLS) * GEN ** (BF_CELLS + AS_CELLS))
    hint_witness(run[0:BF_CELLS], "bf_config")
    bf_check(run)
    as_keep(led, run * GEN ** BF_CELLS)
    bf_hash(run, out)
    for i in mul_range(1, count):
        cfg = run * i ** (BF_CELLS + AS_CELLS)
        bf_std_step(cfg, cfg * GEN ** (BF_CELLS + AS_CELLS))
    last = run * count ** (BF_CELLS + AS_CELLS)
    bf_hash(last, out * GEN ** 2)
    out[GEN ** 4] = 0
    out[GEN ** 5] = 0
    out[GEN ** 6] = 0
    out[GEN ** 7] = 0
    as_keep(last * GEN ** BF_CELLS, nled)
    return 1


# A leaf of the claim wrapper (crates/hub/guests/app_claim_main.py): micro-steps (`bf_leaf` 1) or a segment of a
# private message (`GEN`, guests/private.py). Returns the ledger after.
def app_leaf(out, led, dom_0, dom_1):
    kind = hint_witness("bf_leaf")
    assert log(kind) < 2
    nled = HeapBuf(AS_CELLS)
    done = match(log(kind), range(0, 1), lambda k: bf_steps_leaf(out, led, nled), range(1, 2), lambda k: bf_segment(out, led, nled, dom_0, dom_1))
    return nled
