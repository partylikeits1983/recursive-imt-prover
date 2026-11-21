# Raw BabyBear residues are canonical unsigned integers. The generator of the
# binary base field encodes integer addition in its exponents. A sum of four
# products of BabyBear residues fits strictly below its order, 2^64 - 1.
def bb_reduce(acc, width: Const):
    qr = StackBuf(2)
    hint_witness(qr, "bb_reduction")
    quotient = fs_power(qr[0], width, MODULUS_POWER)
    remainder = fs_power(qr[1], 31, GEN)
    assert acc == quotient * remainder
    return qr[1]

def bb_term(x, y):
    a = fs_power(x, 31, GEN)
    return fs_power(y, 31, a)

def bb_add(x, y):
    a = fs_power(x, 31, GEN)
    b = fs_power(y, 31, GEN)
    return bb_reduce(a*b, 1)

def bb_sub(x, y):
    a = fs_power(x, 31, GEN)
    b = fs_power(y, 31, GEN)
    return bb_reduce(a*MODULUS_POWER/b, 1)

def bb_mul(x, y):
    return bb_reduce(bb_term(x,y), 31)

def bb_unpack(cell, out):
    bytes = StackBuf(16)
    fs_bytes(cell, bytes)
    for j in unroll(0, 4):
        out[GEN ** j] = bytes[4*j] + 256*bytes[4*j+1] + 65536*bytes[4*j+2] + 16777216*bytes[4*j+3]
    return
