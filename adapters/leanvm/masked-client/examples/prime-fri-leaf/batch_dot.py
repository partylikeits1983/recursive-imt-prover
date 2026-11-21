# Precompute the eight BabyBear coefficient windows once per column. Every row
# opened at the same height uses exactly the same weight for that column.
def prepare_weight(tabs):
    digits = StackBuf(64)
    hint_witness(digits, "weight")
    table = HeapBuf(1024)
    values = StackBuf(8)
    for limb in unroll(0, 8):
        a = 1
        raw = 0
        assert log(digits[8*limb+7]) < 8
        for k in unroll(0, 8):
            d = digits[8*limb+k]
            assert log(d) < 16
            a = a * tabs[GEN ** (16*k) * d]
            raw += (2 ** (4*k)) * tabs[GEN ** 272 * d]
        values[limb] = raw
        power = a
        for k in unroll(0, 8):
            base = const(128*limb+16*k)
            table[GEN ** base] = 1
            v = power
            for digit in unroll(1, 16):
                table[GEN ** (base+digit)] = v
                v = v * power
            power = v
    w0 = pack_four(values[0], values[1], values[2], values[3])
    w1 = pack_four(values[4], values[5], values[6], values[7])
    return table, w0, w1

def input_column(table, tabs):
    digits = StackBuf(8)
    hint_witness(digits, "scalar")
    assert log(digits[7]) < 8
    raw = 0
    addresses = StackBuf(8)
    for k in unroll(0, 8):
        d = digits[k]
        assert log(d) < 16
        raw += (2 ** (4*k)) * tabs[GEN ** 272 * d]
        addresses[k] = table * GEN ** (16*k) * d
    lifted = StackBuf(8)
    for limb in unroll(0, 8):
        product = 1
        for k in unroll(0, 8):
            address = addresses[k]
            product = product * address[GEN ** (128*limb)]
        lifted[limb] = product
    if const(AUTHENTICATE == 1):
        if digits[7] == GEN ** 7:
            if raw != 2013265920:
                assert log(digits[6]) < 8
    return lifted, raw

def row_group(tabs, tables: StackBuf(4), old, new, records):
    sum = StackBuf(8)
    for limb in unroll(0, 8):
        sum[limb] = old[GEN ** limb]
    words = StackBuf(4)
    for j in unroll(0, 4):
        product, raw = input_column(tables[j], tabs)
        words[j] = raw
        update = StackBuf(8)
        for limb in unroll(0, 8):
            update[limb] = sum[limb] * product[limb]
        sum = update
    for limb in unroll(0, 8):
        new[GEN ** limb] = reduce_four(tabs, sum[limb])
    block = pack_four(words[0], words[1], words[2], words[3])
    if const(AUTHENTICATE == 1):
        records[1] = block
    row_seal = StackBuf(2)
    keccak_cells([old[GEN ** 8], old[GEN ** 9], block], row_seal)
    new[GEN ** 8] = row_seal[0]
    new[GEN ** 9] = row_seal[1]
    return

def prepare_group(tabs, state, weights, i, records):
    tables = StackBuf(4)
    preimage = StackBuf(10)
    preimage[0] = weights[i*i]
    preimage[1] = weights[i*i*GEN]
    for col in unroll(0, 4):
        table, w0, w1 = prepare_weight(tabs)
        tables[col] = table
        preimage[2+2*col] = w0
        preimage[3+2*col] = w1
    digest = StackBuf(2)
    keccak_cells(preimage, digest)
    weights[i*i*GEN*GEN] = digest[0]
    weights[i*i*GEN*GEN*GEN] = digest[1]
    group = state * i ** (10*ROWS)
    for j in mul_range(1, GEN ** ROWS):
        old = group * j ** 10
        row_group(tabs, tables, old, old * GEN ** (10*ROWS), records * j ** GROUPS * i)
    return

def main():
    tabs = HeapBuf(288)
TABLE_INITIALIZERS
    state = HeapBuf(10*ROWS*(GROUPS+1))
    for j in mul_range(1, GEN ** ROWS):
        row = state * j ** 10
        for limb in unroll(0, 8):
            row[GEN ** limb] = 1
        row[GEN ** 8] = 0
        row[GEN ** 9] = 0
    if const(AUTHENTICATE == 1):
        records = HeapBuf(ROWS*GROUPS)
        trace_root = StackBuf(2)
        hint_witness(trace_root, "trace_root")
    else:
        records = 1
    weights = HeapBuf(2*(GROUPS+1))
    weights[1] = 0
    weights[GEN] = 0
    for i in mul_range(1, GEN ** GROUPS):
        prepare_group(tabs, state, weights, i, records)
    chain = HeapBuf(2*(ROWS+1))
    chain[1] = weights[GEN ** (2*GROUPS)]
    chain[GEN] = weights[GEN ** (2*GROUPS+1)]
    for j in mul_range(1, GEN ** ROWS):
        row = state * GEN ** (10*ROWS*GROUPS) * j ** 10
        packet = StackBuf(12)
        if const(AUTHENTICATE == 1):
            bound_a, bound_b = authenticate_row(records * j ** GROUPS, trace_root, chain[j*j], chain[j*j*GEN])
            packet[0] = bound_a
            packet[1] = bound_b
        else:
            packet[0] = chain[j*j]
            packet[1] = chain[j*j*GEN]
        packet[2] = row[GEN ** 8]
        packet[3] = row[GEN ** 9]
        for limb in unroll(0, 8):
            packet[4+limb] = row[GEN ** limb]
        digest = StackBuf(2)
        keccak_cells(packet, digest)
        chain[j*j*GEN*GEN] = digest[0]
        chain[j*j*GEN*GEN*GEN] = digest[1]
    public = 1
    public[1] = chain[GEN ** (2*ROWS)]
    public[GEN] = chain[GEN ** (2*ROWS+1)]
    return
