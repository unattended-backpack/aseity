# The shielded coins app (`crates/shielded` is its spec), on the machine standard (crates/aseity). This file is the
# transaction and what it shares with the leaf; `shielded_leaf.py` is the leaf, compiled after it into the app under
# the hub's claim wrapper, and `shielded_spend.py` the spend's credential, compiled after it alone under the hub's
# credential wrapper. `reserve.py` is a fact program about the machine, compiled after the app's source.
#
# A TRANSACTION (`sh_transaction`) is proven in zero knowledge by its maker, who alone holds its secrets: the spending
# keys, the notes, their slots and paths. It shows that each spent note is under the anchor it names (or has value
# zero, a dummy), is its key's, and has the tag published, `H("hub/tag" | chain | hub | machine | key | rho)`, of the
# place the proof is told; that the notes made have the commitments published, each with the rho derived from the
# two tags and its index, never one the maker picks; and that the values balance over the integers, the two spent
# and what it brings in against the two made and what it pays out. It builds the transaction's message (anchor, the
# anchor's slot, the tags, the commitments, the account and value paid, then the note ciphertexts, hinted and
# otherwise unconstrained), which binds all of it.
#
# - A spend's credential (`shielded_spend.py`) outputs the message's hash, the place, the expiry and the two tags:
#   the hub checks the place at append, so a tag of another machine never reaches this one.
# - PROOF MODE (`app_proof`) is the opened transaction, which reveals a private commitment through the vault: it
#   derives the domain from the place it is told and asserts it is the machine's, claims the domain, the message's
#   digest, the commitment and the wei it brings in, and asserts its second input is worth nothing (decision 15).
#
# A transaction branches on nothing: every check is an assertion or a product that vanishes, every loop has a fixed
# count. A spend of a dummy climbs the tree like any other and is excused from matching the anchor by the product
# value * (root climbed + anchor), which only a value of zero lets vanish.
#
# LEAF MODE (`app_leaf`, `shielded_leaf.py`) is anyone's to prove: it consumes one message of the machine's inbox.
#
# A count is a cell holding a number below 2^32, little-endian. A value is a cell as the standard hands it over: the
# low sixteen bytes of a uint256 word, big-endian, so its bit i is the cell's bit 8 * (15 - i // 8) + i % 8.

SH_DEPTH = 32
# The bits a count's sums are carried in, and a value's: three values below 2^128 sum below 2^130.
SH_COUNT_BITS = 36
SH_VALUE_BITS = 130
# The tags an address, an inner commitment, a note, a configuration, a transaction's derived rho, a deposit's rho, an
# opened transaction's claim and a history leaf end with: "shld/key", "shld/inr", "shld/not", "shld/cfg", "shld/rho",
# "shld/dep", "shld/opn", "shld/his".
SH_TAG_KEY = 8747515702529517683
SH_TAG_INNER = 8245643620031162483
SH_TAG_NOTE = 8390045780641867891
SH_TAG_CONFIG = 7450751688730503283
SH_TAG_RHO = 8027791883661764723
SH_TAG_DEPOSIT = 8098989659606771827
SH_TAG_OPENED = 7957982790902638707
SH_TAG_HIST = 8316292739673909363
# A stream is hashed in chunks of SH_CHUNK cells into a Keccak state of SH_STATE cells; a posted stream takes fewer
# than SH_CHUNKS chunks (`Codec.MAX_BYTES`).
SH_CHUNK = 17
SH_STATE = 13
SH_CHUNKS = 122
# A transaction's message: the anchor, its slot's word, two tags, two commitments, the account paid and the value
# paid (fifteen cells), then the note's ciphertext (72 cells) and the change's (4 cells). SH_MESSAGE_CHUNKS chunks
# hold it, zeros after.
SH_MESSAGE_BYTES = 1456
SH_MESSAGE_CELLS = 91
SH_MESSAGE_CHUNKS = 6
SH_HEAD = 15
# A deposit's first stream: an inner commitment.
SH_DEPOSIT_BYTES = 32
# The cells of the kind's configuration: the commitment root, the count, the history's root, its count.
SH_CFG = 6
# The machine's rules (`shielded::RULES`): epochs of 2^10 seconds, a lifetime of eight epochs, anchors.
SH_EPOCH_LOG = 10
SH_LIFE = 8
# A spend's kind, as the standard reads it: the low cell of the word of 1.
SH_KIND_SPEND = 1329227995784915872903807060280344576
# The word of 2 as cells: a spend's credential's tag count.
SH_TWO_HI = 2658455991569831745807614120560689152


# The 128 bits of a cell, any cell, each asserted a bit, and the cell's bits 0..32, 32..64 and 64..128 each as a
# number (the coins leaf's `cs_bits`).
def sh_bits(cell):
    bits = HeapBuf(128)
    hint_decompose_bits(bits, cell, 128)
    lo = 0
    for k in unroll(0, 32):
        b = bits[GEN ** k]
        bits[GEN ** k] = b * b
        lo = lo + b * const(2 ** k)
    mid = 0
    for k in unroll(32, 64):
        b = bits[GEN ** k]
        bits[GEN ** k] = b * b
        mid = mid + b * const(2 ** (k - 32))
    hi = 0
    for k in unroll(64, 128):
        b = bits[GEN ** k]
        bits[GEN ** k] = b * b
        hi = hi + b * const(2 ** (k - 64))
    assert cell == lo + mid * const(2 ** 32) + AS_Y * hi
    return bits, lo, mid, hi


# The bits of a cell asserted to be a count, a number below 2^32, widened with zeros to SH_COUNT_BITS.
def sh_small(cell):
    bits, lo, mid, hi = sh_bits(cell)
    assert mid == 0
    assert hi == 0
    wide = HeapBuf(SH_COUNT_BITS)
    for k in unroll(0, 32):
        wide[GEN ** k] = bits[GEN ** k]
    for k in unroll(32, SH_COUNT_BITS):
        wide[GEN ** k] = 0
    return bits, wide


# The bits of a value, any cell, lowest first as a number's, widened with zeros to SH_VALUE_BITS.
def sh_value(cell):
    bits, lo, mid, hi = sh_bits(cell)
    wide = HeapBuf(SH_VALUE_BITS)
    for i in unroll(0, 128):
        wide[GEN ** i] = bits[GEN ** (8 * (15 - i // 8) + i % 8)]
    for k in unroll(128, SH_VALUE_BITS):
        wide[GEN ** k] = 0
    return wide


# The sum of two numbers of `width` bits, bit by bit with its carry (the field's addition is XOR), into `out`; the
# last carry is asserted zero.
def sh_add(a, b, out, width: Const):
    carry = 0
    for k in unroll(0, width):
        x = a[GEN ** k]
        y = b[GEN ** k]
        out[GEN ** k] = x + y + carry
        carry = x * y + carry * (x + y)
    assert carry == 0
    return


# The count whose bits are at `bits`.
def sh_number(bits):
    total = 0
    for k in unroll(0, SH_COUNT_BITS):
        total = total + bits[GEN ** k] * const(2 ** k)
    return total


# The root a leaf climbs to through `depth` levels from the index whose bits are at `bits`, by the siblings at
# `sib`, the lowest first, two cells each; `node` is the caller's, 2 * depth + 2 cells.
def sh_climb(l0, l1, bits, sib, node, depth: Const):
    node[GEN ** 0] = l0
    node[GEN ** 1] = l1
    for k in unroll(0, depth):
        b = bits[GEN ** k]
        n0 = node[GEN ** (2 * k)]
        n1 = node[GEN ** (2 * k + 1)]
        s0 = sib[GEN ** (2 * k)]
        s1 = sib[GEN ** (2 * k + 1)]
        # With the bit set the node is the right child: the two change places.
        d0 = b * (n0 + s0)
        d1 = b * (n1 + s1)
        keccak([n0 + d0, n1 + d1], [s0 + d0, s1 + d1], node[2 * k + 2:2 * k + 4])
    return node[GEN ** (2 * depth)], node[GEN ** (2 * depth + 1)]


# The digest of a stream whose `chunks` chunks (a power of GEN) are at `data` and whose length is `word`: `flat` of
# `crates/coins`, as the hub's inbox hashes a stream.
def sh_digest(data, chunks, word):
    chain = HeapBuf((chunks * GEN) ** SH_STATE)
    for k in unroll(0, SH_STATE):
        chain[GEN ** k] = 0
    for i in mul_range(1, chunks):
        st = chain * i ** SH_STATE
        nxt = st * GEN ** SH_STATE
        blk = data * i ** SH_CHUNK
        keccak_cells(blk[0:SH_CHUNK], nxt[0:SH_STATE], state=st[0:SH_STATE], final=0)
    last = chain * chunks ** SH_STATE
    digest = StackBuf(2)
    keccak_cells([word, 0], digest, state=last[0:SH_STATE])
    return digest[0], digest[1]


# A stream as posted, loaded: its chunks (a power of GEN, fewer than SH_CHUNKS) and its length (a number) are
# hinted, then its chunks, which `data` (the caller's, SH_CHUNKS * SH_CHUNK cells) takes. Returns its digest, its
# chunks and its length. They are the prover's word until the digest is one the inbox held.
def sh_stream(data):
    chunks = hint_witness("sh_chunks")
    assert log(chunks) < SH_CHUNKS
    word = hint_witness("sh_length")
    chain = HeapBuf((chunks * GEN) ** SH_STATE)
    for k in unroll(0, SH_STATE):
        chain[GEN ** k] = 0
    for i in mul_range(1, chunks):
        st = chain * i ** SH_STATE
        nxt = st * GEN ** SH_STATE
        blk = data * i ** SH_CHUNK
        hint_witness(blk[0:SH_CHUNK], "sh_block")
        keccak_cells(blk[0:SH_CHUNK], nxt[0:SH_STATE], state=st[0:SH_STATE], final=0)
    last = chain * chunks ** SH_STATE
    digest = StackBuf(2)
    keccak_cells([word, 0], digest, state=last[0:SH_STATE])
    return digest[0], digest[1], chunks, word


# A spent note, under the anchor (a0, a1), on the machine at the place `pl`. Its key, note and slot are hinted.
# Returns its value's bits, its value and its tag.
def sh_spend(a0, a1, pl):
    key = StackBuf(2)
    hint_witness(key, "sh_key")
    note = StackBuf(5)
    hint_witness(note, "sh_note")
    slot = StackBuf(1)
    hint_witness(slot, "sh_slot")
    value = note[0]
    owner = StackBuf(2)
    keccak_cells([key[0], key[1], SH_TAG_KEY], owner)
    inner = StackBuf(2)
    keccak_cells([owner[0], owner[1], note[3], note[4], SH_TAG_INNER], inner)
    cm = StackBuf(2)
    keccak_cells([inner[0], inner[1], value, note[1], note[2], SH_TAG_NOTE], cm)
    # Under the anchor, unless its value is zero.
    sbits, swide = sh_small(slot[0])
    sib = HeapBuf(2 * SH_DEPTH)
    hint_witness(sib[0:2 * SH_DEPTH], "sh_cm_path")
    path0 = HeapBuf(66)
    r0, r1 = sh_climb(cm[0], cm[1], sbits, sib, path0, SH_DEPTH)
    assert value * (r0 + a0) == 0
    assert value * (r1 + a1) == 0
    vbits = sh_value(value)
    t0, t1 = as_cred_tag(pl, key[0], key[1], note[1], note[2])
    return vbits, value, t0, t1


# A note made, with the rho (r0, r1) the transaction derives; its owner, value and rcm hinted. Returns its value's
# bits and its commitment.
def sh_make(r0, r1):
    note = StackBuf(5)
    hint_witness(note, "sh_out")
    inner = StackBuf(2)
    keccak_cells([note[0], note[1], note[3], note[4], SH_TAG_INNER], inner)
    cm = StackBuf(2)
    keccak_cells([inner[0], inner[1], note[2], r0, r1, SH_TAG_NOTE], cm)
    vbits = sh_value(note[2])
    return vbits, cm[0], cm[1]


# A transaction on the machine at the place `pl`, bringing in the wei of the value cell `din`: its message's cells
# into `msg` (SH_MESSAGE_CHUNKS * SH_CHUNK cells: the head, the hinted ciphertexts, zeros after). Returns the second
# spent note's value.
def sh_transaction(pl, din, msg):
    hint_witness(msg[0:4], "sh_anchor")
    # The account paid and the value paid, both public.
    hint_witness(msg[12:15], "sh_pay")
    va, xa, ta0, ta1 = sh_spend(msg[GEN ** 0], msg[GEN ** 1], pl)
    vb, xb, tb0, tb1 = sh_spend(msg[GEN ** 0], msg[GEN ** 1], pl)
    msg[GEN ** 4] = ta0
    msg[GEN ** 5] = ta1
    msg[GEN ** 6] = tb0
    msg[GEN ** 7] = tb1
    # Each note made takes the rho the tags and its index derive.
    ra = StackBuf(2)
    keccak_cells([ta0, ta1, tb0, tb1, 0, SH_TAG_RHO], ra)
    rb = StackBuf(2)
    keccak_cells([ta0, ta1, tb0, tb1, 1, SH_TAG_RHO], rb)
    oa, ma0, ma1 = sh_make(ra[0], ra[1])
    ob, mb0, mb1 = sh_make(rb[0], rb[1])
    msg[GEN ** 8] = ma0
    msg[GEN ** 9] = ma1
    msg[GEN ** 10] = mb0
    msg[GEN ** 11] = mb1
    # The values balance over the integers: spent and brought in against made and paid.
    vp = sh_value(msg[GEN ** 14])
    spent = HeapBuf(SH_VALUE_BITS)
    both = HeapBuf(SH_VALUE_BITS)
    sh_add(va, vb, both, SH_VALUE_BITS)
    vd = sh_value(din)
    sh_add(both, vd, spent, SH_VALUE_BITS)
    made = HeapBuf(SH_VALUE_BITS)
    sh_add(oa, ob, made, SH_VALUE_BITS)
    total = HeapBuf(SH_VALUE_BITS)
    sh_add(made, vp, total, SH_VALUE_BITS)
    for k in unroll(0, SH_VALUE_BITS):
        assert spent[GEN ** k] == total[GEN ** k]
    hint_witness(msg[SH_HEAD:SH_MESSAGE_CELLS], "sh_ct")
    for k in unroll(SH_MESSAGE_CELLS, SH_MESSAGE_CHUNKS * SH_CHUNK):
        msg[GEN ** k] = 0
    return xb


# The claim of an opened transaction on the machine of (dom_0, dom_1), whose message's digest is (d0, d1), opening
# the private commitment (c0, c1) and bringing in the wei of the value cell `v`.
def sh_opened_claim(dom_0, dom_1, d0, d1, c0, c1, v, out):
    keccak_cells([dom_0, dom_1, d0, d1, c0, c1, v, SH_TAG_OPENED], out[0:2])
    return


# Proof mode: an opened transaction, its claim into `out`. The place it is told derives the machine's domain, which
# is the one the wrapper hands over, so its tags are of this machine.
def app_proof(out, dom_0, dom_1):
    pl = HeapBuf(6)
    hint_witness(pl[0:6], "sh_place")
    e0, e1 = as_place_domain(pl)
    assert e0 == dom_0
    assert e1 == dom_1
    # The wei the reveal brings in, and the blind the commitment hides the message's digest under.
    op = StackBuf(3)
    hint_witness(op, "sh_open")
    msg = HeapBuf(SH_MESSAGE_CHUNKS * SH_CHUNK)
    xb = sh_transaction(pl, op[0], msg)
    assert xb == 0
    d0, d1 = sh_digest(msg, GEN ** SH_MESSAGE_CHUNKS, const(SH_MESSAGE_BYTES))
    c0, c1 = as_commit(d0, d1, op[1], op[2])
    sh_opened_claim(dom_0, dom_1, d0, d1, c0, c1, op[0], out)
    return
