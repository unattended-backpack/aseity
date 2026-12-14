# A transfer's credential (`coins::Transfer::credential`), compiled alone under the hub's credential wrapper, which
# publishes `H(pid | H(outputs) | "hub/cred")`. The outputs are the standard's (`docs/posted-standard.md`,
# "Credential outputs"), sixteen cells: the payload's hash, the chain, the hub, the machine, the expiry, one tag and
# the key the secret discloses. The secret is the owner's and the proof is zero knowledge, so the outputs show the
# key and the tag and nothing of the secret. The payload's hash, the place, the nonce and the expiry are hinted and
# otherwise unconstrained: the hub checks the hash and the place against the entry at append, and the standard the
# expiry against its window. The tag and the key derive from the place's cells the outputs carry.

# The number 1 as a word's second cell: one tag.
CS_ONE_HI = 1329227995784915872903807060280344576


def app_fact(out):
    pl = HeapBuf(6)
    hint_witness(pl[0:6], "cs_place")
    secret = StackBuf(2)
    hint_witness(secret, "cs_secret")
    x = StackBuf(2)
    hint_witness(x, "cs_nonce")
    expiry = StackBuf(2)
    hint_witness(expiry, "cs_expiry")
    m = StackBuf(2)
    hint_witness(m, "cs_msg")
    t0, t1 = as_cred_tag(pl, secret[0], secret[1], x[0], x[1])
    k0, k1 = as_cred_key(pl, secret[0], secret[1])
    keccak_cells([m[0], m[1], pl[GEN ** 0], pl[GEN ** 1], pl[GEN ** 2], pl[GEN ** 3], pl[GEN ** 4], pl[GEN ** 5], expiry[0], expiry[1], 0, CS_ONE_HI, t0, t1, k0, k1], out[0:2])
    return
