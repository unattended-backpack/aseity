def main():
    buf = HeapBuf(8194)
    buf[1] = 5
    buf[GEN] = 7
    for i in mul_range(1, GEN ** 4096):
        b = i * i
        keccak(buf[b:b + 2], buf[b:b + 2], buf[b * GEN ** 2:b * GEN ** 2 + 2])
    p = GEN ** 0
    p[1] = buf[GEN ** 8192]
    p[GEN] = buf[GEN ** 8193]
    return
