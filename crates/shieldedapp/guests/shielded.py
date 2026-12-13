# The shielded coins app (`crates/shielded` is its spec), in the two modes of the hub's claim wrapper, on the machine
# standard (crates/aseity). This file is the transaction and what it shares with the leaf; `shielded_leaf.py` is the
# leaf, compiled after it into the app. The payment fact program (`shielded_fact.py`) is compiled after this file
# alone, so it holds no leaf, and the leaf can hold the fact program's id without that id depending on itself.
#
# PROOF MODE (`app_proof`) is a transaction, proven in zero knowledge by its maker, who alone holds its secrets: the
# spending keys, the notes, their slots and paths. It shows that each spent note is under the anchor it names (or
# has value zero, a dummy), is its key's, and has the nullifier published; that the notes made have the commitments
# published, each with the rho derived from the two nullifiers and its index, never one the maker picks; and that
# the values balance, the two spent against the two made and what the transaction pays out, over the integers. It
# claims the hash of the machine's domain and the digest of the whole message, the account paid, the value paid and
# the note ciphertexts (hinted, and otherwise unconstrained) among it. It reads no state but the anchor, so it is made
# once, whatever the machine does meanwhile.
#
# A transaction branches on nothing: every check is an assertion or a product that vanishes, every loop has a fixed
# count, so every transaction runs the same instructions and announces the same sizes. A spend of a dummy climbs the
# tree like any other and is excused from matching the anchor by the product value * (root climbed + anchor), which
# only a value of zero lets vanish.
#
# LEAF MODE (`app_leaf`) is anyone's to prove: it consumes one message of the machine's inbox, and holds no secret.
# It loads the message's first stream as posted, takes the message as the standard does (`as_take`), and then:
#
# - A witnessed message is a transaction's published data, SH_MESSAGE_BYTES bytes (`Published::message`): thirteen
#   cells, then the note's ciphertext and the change's, whose witness is the transaction's proof. The leaf applies
#   it: the anchor is a root in the history and its first cell is not zero; each nullifier goes into the sorted list
#   after a leaf below it whose next is above it (or none), so it was not in the list; the two commitments take the
#   next two slots; the history takes the new root; what it pays out goes into the outbox. Every one of these is an
#   assertion: a message that fails one is no message any leaf consumes, and the operator leaves it out. The leaf
#   names the claim, so the hub settles it only beside the transaction's proof.
# - A queued message that brings wei, whose first stream is 32 bytes, whose value is below 2^128 and for which the
#   trees have room, is a deposit: the note of that inner commitment, of that value, with the rho of the domain and
#   the inbox's accumulator before it, takes the next two slots (the second left empty), and the history the new
#   root. A commitment (its first stream empty) puts its wei in the standard's escrow, and a cancel cancels
#   (`as_wei`). Any other message that brings wei is paid back to its account. Nothing here is asserted of what the
#   poster chose, so no message posted on L1 stops the machine.
# - A reveal is a transaction's published data too: it claims the escrow's entry of its commitment, whose wei goes
#   into the transaction's balance, and applies as a witnessed message does.
# - Any other message changes nothing but the inbox.
#
# The commitment tree, the nullifier tree and the history are each of depth SH_DEPTH. Every transaction and every
# deposit takes two commitment slots and adds a root, so the slots each takes follow from the count alone:
# commitments at count and count + 1, nullifier leaves at count + 1 and count + 2 (leaf 0 is the list's head; a
# deposit writes none), the root at count / 2 + 1.
#
# A count is a cell holding a number below 2^32, little-endian. A value is a cell as the standard hands it over: the
# low sixteen bytes of a uint256 word, big-endian, so its bit i is the cell's bit 8 * (15 - i // 8) + i % 8.

SH_DEPTH = 32
# The bits a count's sums are carried in, and a value's: three values below 2^128 sum below 2^130.
SH_COUNT_BITS = 36
SH_VALUE_BITS = 130
# The tags an address, an inner commitment, a note, a nullifier, a nullifier leaf, a configuration, a claim, a
# transaction's derived rho and a deposit's rho end with: "shld/key", "shld/inr", "shld/not", "shld/nul",
# "shld/nfl", "shld/cfg", "shld/clm", "shld/rho", "shld/dep".
SH_TAG_KEY = 8747515702529517683
SH_TAG_INNER = 8245643620031162483
SH_TAG_NOTE = 8390045780641867891
SH_TAG_NULLIFIER = 7815273878198708339
SH_TAG_NF_LEAF = 7811051753548048499
SH_TAG_CONFIG = 7450751688730503283
SH_TAG_CLAIM = 7884786102818334835
SH_TAG_RHO = 8027791883661764723
SH_TAG_DEPOSIT = 8098989659606771827
SH_TAG_OPENED = 7957982790902638707
# A payment's fact (`shielded_fact.py`) ends with "shld/anc"; a fact entry's commitment with "pcs/fact" (the hub's
# `Codec.FACTED`); a fact's word with "hub/fact" (the hub's fact wrapper's tag).
SH_TAG_ANCHORED = 7164770913369221235
SH_TAG_FACTED = 8386654022604645232
SH_TAG_HUB_FACT = 8386654022603535720
# The payment fact program's id, two cells. Zero in this file; the leaf is compiled with the id set (crates/shieldedapp,
# `app`), and the fact program, compiled from this file without the leaf, with zero.
SH_FACT_P0 = 0
SH_FACT_P1 = 0
# A fact entry's first stream: a transaction's message, then the anchor's slot as a word (a count's cell, then a zero
# cell). Its cells: the message's, then the slot's two.
SH_FACT_BYTES = 1456
# A stream is hashed in chunks of SH_CHUNK cells into a Keccak state of SH_STATE cells; a posted stream takes fewer
# than SH_CHUNKS chunks (`Codec.MAX_BYTES`).
SH_CHUNK = 17
SH_STATE = 13
SH_CHUNKS = 122
# A transaction's message: the anchor, two nullifiers, two commitments, the account paid and the value paid
# (thirteen cells), then the note's ciphertext (72 cells) and the change's (4 cells). SH_MESSAGE_CHUNKS chunks hold
# it, zeros after.
SH_MESSAGE_BYTES = 1424
SH_MESSAGE_CELLS = 89
SH_MESSAGE_CHUNKS = 6
SH_HEAD = 13
# A deposit's first stream: an inner commitment.
SH_DEPOSIT_BYTES = 32
# The cells of the kind's configuration: the commitment root, the count, the nullifier root, the history's root.
SH_CFG = 7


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
    assert cell == lo + mid * const(2 ** 32) + Y_TOWER * hi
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


# A spent note, under the anchor (a0, a1). Its key, note and slot are hinted. Returns its value's bits and the
# nullifier.
def sh_spend(a0, a1):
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
    nf = StackBuf(2)
    keccak_cells([key[0], key[1], note[1], note[2], SH_TAG_NULLIFIER], nf)
    return vbits, nf[0], nf[1]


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


# The claim on the machine of (dom_0, dom_1): its domain, the digest (d0, d1) of the transaction's whole message, a
# tag. `crates/shielded`'s `Published::claim`.
def sh_claim(dom_0, dom_1, d0, d1, out):
    keccak_cells([dom_0, dom_1, d0, d1, SH_TAG_CLAIM], out[0:2])
    return


# The claim of a transaction that opens the private commitment (c0, c1), bringing in the wei of the value cell `v`.
def sh_opened_claim(dom_0, dom_1, d0, d1, c0, c1, v, out):
    keccak_cells([dom_0, dom_1, d0, d1, c0, c1, v, SH_TAG_OPENED], out[0:2])
    return


# The digest of a transaction's message whose head (SH_HEAD cells) is at `msg`: the note ciphertexts are hinted
# after it.
def sh_message_digest(msg):
    blk = HeapBuf(SH_MESSAGE_CHUNKS * SH_CHUNK)
    for k in unroll(0, SH_HEAD):
        blk[GEN ** k] = msg[GEN ** k]
    hint_witness(blk[SH_HEAD:SH_MESSAGE_CELLS], "sh_ct")
    for k in unroll(SH_MESSAGE_CELLS, SH_MESSAGE_CHUNKS * SH_CHUNK):
        blk[GEN ** k] = 0
    d0, d1 = sh_digest(blk, GEN ** SH_MESSAGE_CHUNKS, const(SH_MESSAGE_BYTES))
    return d0, d1


# Proof mode: one transaction, its claim into `out`.
def app_proof(out, dom_0, dom_1):
    anchor = StackBuf(2)
    hint_witness(anchor, "sh_anchor")
    # The account paid and the value paid, both public.
    pay = StackBuf(3)
    hint_witness(pay, "sh_pay")
    va, na0, na1 = sh_spend(anchor[0], anchor[1])
    vb, nb0, nb1 = sh_spend(anchor[0], anchor[1])
    # Through the vault: whether the transaction opens a private commitment, the wei that brings in, and the blind
    # the commitment hides the message's digest under. A transaction that opens none brings nothing in.
    op = StackBuf(4)
    hint_witness(op, "sh_open")
    assert op[0] * op[0] == op[0]
    assert (1 + op[0]) * op[1] == 0
    # Each note made takes the rho the nullifiers and its index derive.
    ra = StackBuf(2)
    keccak_cells([na0, na1, nb0, nb1, 0, SH_TAG_RHO], ra)
    rb = StackBuf(2)
    keccak_cells([na0, na1, nb0, nb1, 1, SH_TAG_RHO], rb)
    oa, ma0, ma1 = sh_make(ra[0], ra[1])
    ob, mb0, mb1 = sh_make(rb[0], rb[1])
    # The values balance over the integers: spent against made and paid.
    vp = sh_value(pay[2])
    spent = HeapBuf(SH_VALUE_BITS)
    both = HeapBuf(SH_VALUE_BITS)
    sh_add(va, vb, both, SH_VALUE_BITS)
    vd = sh_value(op[1])
    sh_add(both, vd, spent, SH_VALUE_BITS)
    made = HeapBuf(SH_VALUE_BITS)
    sh_add(oa, ob, made, SH_VALUE_BITS)
    total = HeapBuf(SH_VALUE_BITS)
    sh_add(made, vp, total, SH_VALUE_BITS)
    for k in unroll(0, SH_VALUE_BITS):
        assert spent[GEN ** k] == total[GEN ** k]
    msg = HeapBuf(SH_HEAD)
    msg[GEN ** 0] = anchor[0]
    msg[GEN ** 1] = anchor[1]
    msg[GEN ** 2] = na0
    msg[GEN ** 3] = na1
    msg[GEN ** 4] = nb0
    msg[GEN ** 5] = nb1
    msg[GEN ** 6] = ma0
    msg[GEN ** 7] = ma1
    msg[GEN ** 8] = mb0
    msg[GEN ** 9] = mb1
    msg[GEN ** 10] = pay[0]
    msg[GEN ** 11] = pay[1]
    msg[GEN ** 12] = pay[2]
    d0, d1 = sh_message_digest(msg)
    if op[0] == 1:
        c0, c1 = as_commit(d0, d1, op[2], op[3])
        sh_opened_claim(dom_0, dom_1, d0, d1, c0, c1, op[1], out)
    else:
        sh_claim(dom_0, dom_1, d0, d1, out)
    return


