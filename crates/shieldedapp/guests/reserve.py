# A fact program about a shielded machine (crates/shielded), compiled after the shielded guest, whose functions it
# uses: a note worth at least `floor` wei is held, unspent, at a configuration, and nothing says which. It states
#
#   H(configuration, H(payload | floor | tag | domain | "shld/rsv"))    with    tag = H(key | rho | payload | "shld/rsv")
#
# The configuration is the hash the hub holds of a shielded machine, opened by the standard (`as_hash`) from the
# kind's word and the ledger. The prover knows a spending key and a note of it: the note's commitment is in the
# commitment tree, its spending tag, which only that key derives, is not in the standard's spent list, and its value
# is at least `floor`. The spending tag is of the place the prover is told; the domain that place derives is in the
# statement, so a reader checks it is the machine it reads, and a place of another machine proves nothing of this
# one. The proof is made in zero knowledge, so the key, the note and its place stay the prover's.
#
# The payload is the reader's to build: what the fact authorizes, so that it is used where it was meant to be. The
# tag lets a reader refuse one note behind two facts of one payload, and links nothing across payloads. It is of the
# key and the note's `rho`, and not of the spending tag, which the spend publishes: that would name the note the
# moment it is spent.


# 1 if the number whose bits are at `a`, lowest first, is below the one at `b`, else 0; 128 bits each.
def rs_below(a, b):
    lt = 0
    eq = 1
    for k in unroll(0, 128):
        x = a[GEN ** (127 - k)]
        y = b[GEN ** (127 - k)]
        lt = lt + eq * y * (1 + x)
        eq = eq * (1 + x + y)
    return lt


def app_fact(out):
    # out: HeapBuf(2). The kind's cells and the ledger: the configuration.
    cfg = HeapBuf(SH_CFG)
    hint_witness(cfg[0:SH_CFG], "rs_config")
    app = HeapBuf(2)
    sh_hash(cfg, app)
    led = HeapBuf(AS_CELLS)
    hint_witness(led[0:AS_CELLS], "as_ledger")
    pl = HeapBuf(6)
    hint_witness(pl[0:6], "sh_place")
    climbed = HeapBuf(66)
    sib = HeapBuf(2 * SH_DEPTH)
    c0, c1 = as_hash(app[GEN ** 0], app[GEN ** 1], led)
    dom0, dom1 = as_place_domain(pl)
    # The note, under the commitment root whatever its value, and its spending tag, as `sh_spend` reads a spent note.
    key = StackBuf(2)
    hint_witness(key, "sh_key")
    note = StackBuf(5)
    hint_witness(note, "sh_note")
    slot = StackBuf(1)
    hint_witness(slot, "sh_slot")
    owner = StackBuf(2)
    keccak_cells([key[0], key[1], SH_TAG_KEY], owner)
    inner = StackBuf(2)
    keccak_cells([owner[0], owner[1], note[3], note[4], SH_TAG_INNER], inner)
    cm = StackBuf(2)
    keccak_cells([inner[0], inner[1], note[0], note[1], note[2], SH_TAG_NOTE], cm)
    sbits, swide = sh_small(slot[0])
    hint_witness(sib[0:2 * SH_DEPTH], "sh_cm_path")
    r0, r1 = sh_climb(cm[0], cm[1], sbits, sib, climbed, SH_DEPTH)
    assert r0 == cfg[GEN ** 0]
    assert r1 == cfg[GEN ** 1]
    vbits = sh_value(note[0])
    sp0, sp1 = as_cred_tag(pl, key[0], key[1], note[1], note[2])
    as_tag_fresh(led[GEN ** 12], led[GEN ** 13], sp0, sp1)
    # Worth the floor.
    floor = StackBuf(1)
    hint_witness(floor, "rs_floor")
    fbits = sh_value(floor[0])
    assert rs_below(vbits, fbits) == 0
    # The statement, for the payload the reader built.
    payload = StackBuf(2)
    hint_witness(payload, "rs_payload")
    tag = StackBuf(2)
    keccak_cells([key[0], key[1], note[1], note[2], payload[0], payload[1], 8535291266671077491], tag)
    statement = StackBuf(2)
    keccak_cells([payload[0], payload[1], floor[0], tag[0], tag[1], dom0, dom1, 8535291266671077491], statement)
    keccak([c0, c1], statement, out[0:2])
    return
