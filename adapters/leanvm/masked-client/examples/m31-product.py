# g^a represents the canonical M31 residue a. Advice supplies little-endian
# base-16 digits of b, the integer quotient, and the canonical remainder.
from snark_lib import *

P = 2147483647

# The equality below checks a*b = q*P+r in the exponent of a generator of
# order 2^64-1. The bounded integers on both sides are smaller than that order,
# so the equality holds over the integers. The remainder is canonical.
def multiply(a, b, tables):
    digits = StackBuf(24)
    hint_witness(digits, "digits")
    assert log(digits[7]) < 8
    assert log(digits[15]) < 8
    assert log(digits[23]) < 8
    small = HeapBuf(16)
    small[1] = 1
    for j in unroll(1, 16):
        small[GEN ** j] = small[GEN ** (j - 1)] * a
    lhs = 1
    y = 1
    quotient = 1
    remainder = 1
    for k in unroll(0, 8):
        j = const(7-k)
        v = digits[j]
        q = digits[8+j]
        r = digits[16+j]
        assert log(v) < 16
        assert log(q) < 16
        assert log(r) < 16
        factor = GEN ** (16*j)
        y = y * tables[factor * v]
        quotient = quotient * tables[GEN ** 128 * factor * q]
        remainder = remainder * tables[factor * r]
        for s in unroll(0, 4):
            lhs = lhs * lhs
        lhs = lhs * small[v]
    assert y == b
    assert remainder != GEN ** P
    assert lhs == quotient * remainder
    return remainder

def main():
    tables = HeapBuf(256)
TABLE_INITIALIZERS
    seq = HeapBuf(N+2)
    seq[1] = GEN ** 7
    seq[GEN] = GEN ** 19
    for i in mul_range(1, GEN ** N):
        seq[i*GEN*GEN] = multiply(seq[i], seq[i*GEN], tables)
    p = 1
    p[1] = seq[GEN ** N]
    p[GEN] = seq[GEN ** (N+1)]
    return
