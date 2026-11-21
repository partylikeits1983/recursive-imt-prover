from snark_lib import *

Y_TOWER = 18446744073709551616

@inline
def pack_four(a, b, c, d):
    return (a + (2 ** 32) * b) + Y_TOWER * (c + (2 ** 32) * d)

# q < 2^33, r < 2^31 and 4 products of 31-bit integers plus a carried
# remainder all fit beneath the group order 2^64-1. Equality of the encodings
# therefore checks an integer equality. A redundant carry still represents
# the same field element. The reference digest pins the canonical final result.
def reduce_four(tabs, acc):
    qr = StackBuf(17)
    hint_witness(qr, "reduction")
    assert log(qr[8]) < 2
    assert log(qr[16]) < 8
    qp = 1
    r = 1
    for k in unroll(0, 9):
        d = qr[k]
        assert log(d) < 16
        qp = qp * tabs[GEN ** (128+16*k) * d]
    for k in unroll(0, 8):
        d = qr[9+k]
        assert log(d) < 16
        r = r * tabs[GEN ** (16*k) * d]
    assert acc == qp * r
    return r

