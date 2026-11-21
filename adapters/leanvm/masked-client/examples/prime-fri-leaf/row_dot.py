# Encode integers as powers of GEN. Multiplying two encodings adds their exponents.
# All eight limbs share the same four-bit table for the current trace value.
def add_column(tabs, accum: StackBuf(8), seal: StackBuf(2)):
    digits = StackBuf(72)
    hint_witness(digits, "column")
    a = 1
    raw = 0
    assert log(digits[7]) < 8
    for k in unroll(0, 8):
        d = digits[k]
        assert log(d) < 16
        a = a * tabs[(GEN ** (16*k)) * d]
        raw += (2 ** (4*k)) * tabs[(GEN ** 272) * d]
    small = HeapBuf(16)
    small[1] = 1
    for d in unroll(1, 16):
        small[GEN ** d] = small[GEN ** (d-1)] * a
    result = StackBuf(8)
    weight = StackBuf(8)
    for limb in unroll(0, 8):
        value = 0
        term = 1
        assert log(digits[8 + 8*limb + 7]) < 8
        for j in unroll(0, 8):
            k = const(7-j)
            d = digits[8 + 8*limb + k]
            assert log(d) < 16
            value += (2 ** (4*k)) * tabs[(GEN ** 272) * d]
            for shift in unroll(0, 4):
                term = term * term
            term = term * small[d]
        weight[limb] = value
        result[limb] = accum[limb] * term
    w0 = pack_four(weight[0], weight[1], weight[2], weight[3])
    w1 = pack_four(weight[4], weight[5], weight[6], weight[7])
    digest = StackBuf(2)
    keccak_cells([seal[0], seal[1], raw, w0, w1], digest)
    return result, digest

def group(tabs, state, i):
    pos = i ** 10
    acc = StackBuf(8)
    for limb in unroll(0, 8):
        acc[limb] = state[pos * GEN ** limb]
    seal = [state[pos * GEN ** 8], state[pos * GEN ** 9]]
    for column in unroll(0, 4):
        acc, seal = add_column(tabs, acc, seal)
    for limb in unroll(0, 8):
        state[pos * GEN ** (10+limb)] = reduce_four(tabs, acc[limb])
    state[pos * GEN ** 18] = seal[0]
    state[pos * GEN ** 19] = seal[1]
    return

def main():
    tabs = HeapBuf(288)
TABLE_INITIALIZERS
    state = HeapBuf(10 * (GROUPS+1))
    for limb in unroll(0, 8):
        state[GEN ** limb] = 1
    state[GEN ** 8] = 0
    state[GEN ** 9] = 0
    for i in mul_range(1, GEN ** GROUPS):
        group(tabs, state, i)
    final = StackBuf(10)
    final[0] = state[GEN ** (10*GROUPS+8)]
    final[1] = state[GEN ** (10*GROUPS+9)]
    for limb in unroll(0, 8):
        final[2+limb] = state[GEN ** (10*GROUPS+limb)]
    result = StackBuf(2)
    keccak_cells(final, result)
    public = 1
    public[1] = result[0]
    public[GEN] = result[1]
    return
