# The zero-knowledge lift: zkDSL appended to upstream's guest helpers, guests/zk.py (the zero-knowledge verifier)
# and the hub's app pieces (hub.py's hub_word, app_identity, app_page, app_evaluate, used as vendored).
#
# It is the hub's lift with zk_verify_execution in place of verify_sub. It is given an app's rows, hashes them to the
# app's id, and rebuilds the leaf's word hash(id | statement | HUB_TAG_ONE); it verifies a zero-knowledge proof of
# a program of the hub's bytecode size under the IV it is told and that word as the public input, and answers the
# claim the verification leaves on the program's bytecode from the rows. A proof made with another id carries
# another word; a proof of other rows leaves a claim the rows do not meet. It publishes the word.
#
# What the program reads of the leaf (the zero-knowledge proof) hides the leaf's witness by itself, so the program's
# own proof is plain.


def main():
    # The app's page count in the exponent, its leaf's statement, and the IV its proof was made under.
    lift = StackBuf(5)
    hint_witness(lift, "lift_head")
    assert log(lift[0]) < APP_PAGES_MAX + 1
    pages = lift[0]
    chunks = pages ** APP_PAGE_CHUNKS
    image = HeapBuf(pages ** APP_PAGE_SPAN)
    p_0, p_1 = app_identity(pages, chunks, image)
    w_0, w_1 = hub_word(p_0, p_1, lift[1], lift[2])
    fsiv = HeapBuf(2)
    fsiv[1] = lift[3]
    fsiv[GEN] = lift[4]
    pib = HeapBuf(2)
    pib[1] = w_0
    pib[GEN] = w_1
    claim = HeapBuf(const(BYTECODE_VARS + 1))
    zk_verify_execution(fsiv, pib, claim)
    app_evaluate(pages, image, claim)
    p = GEN ** 0
    p[1] = w_0
    p[GEN] = w_1
    return
