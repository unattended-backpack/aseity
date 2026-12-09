def main():
    w = StackBuf(4)
    hint_witness(w, "preimage")
    d = StackBuf(2)
    keccak(w[0:2], w[2:4], d)
    p = GEN ** 0
    p[1] = d[0]
    p[GEN] = d[1]
    return
