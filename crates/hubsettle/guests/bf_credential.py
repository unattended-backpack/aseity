# A Brainfuck message's credential (`machine::credential`), compiled alone under the hub's credential wrapper, which
# publishes `H(pid | H(outputs) | "hub/cred")`. The outputs are the standard's (`docs/posted-standard.md`, "Credential
# outputs"), fourteen cells: the payload's hash, the chain, the hub, the machine, the expiry and one tag, with no key.
# Brainfuck carries the credential and ignores it but for its expiry (plan v4, decision 19): it is repeatable and
# keeps no spent tags, so the tag of a fresh nonce is the poster's own mark and guards nothing. The proof is zero
# knowledge; the secret behind the tag stays the poster's. The payload's hash, the place, the nonce and the expiry
# are hinted and otherwise unconstrained: the hub checks the hash and the place at append, the standard the expiry.

# The number 1 as a word's second cell: one tag.
BC_ONE_HI = 1329227995784915872903807060280344576


def app_fact(out):
    pl = HeapBuf(6)
    hint_witness(pl[0:6], "bc_place")
    secret = StackBuf(2)
    hint_witness(secret, "bc_secret")
    x = StackBuf(2)
    hint_witness(x, "bc_nonce")
    expiry = StackBuf(2)
    hint_witness(expiry, "bc_expiry")
    m = StackBuf(2)
    hint_witness(m, "bc_msg")
    t0, t1 = as_cred_tag(pl, secret[0], secret[1], x[0], x[1])
    keccak_cells([m[0], m[1], pl[GEN ** 0], pl[GEN ** 1], pl[GEN ** 2], pl[GEN ** 3], pl[GEN ** 4], pl[GEN ** 5], expiry[0], expiry[1], 0, BC_ONE_HI, t0, t1], out[0:2])
    return
