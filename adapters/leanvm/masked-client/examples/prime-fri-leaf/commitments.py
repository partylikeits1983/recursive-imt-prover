from snark_lib import *

FS_TRANSCRIPT

ROW_READERS

def authenticate(a, b, root0, root1, bits: StackBuf(DEPTH), height: Const):
    for level in unroll(0, height):
        sibling = StackBuf(2)
        hint_witness(sibling, "sibling")
        side = bits[DEPTH-height+level]
        dx = side * (sibling[0] + a)
        dy = side * (sibling[1] + b)
        parent = StackBuf(2)
        keccak_cells([NODE_TAG, a + dx, b + dy, sibling[0] + dx, sibling[1] + dy], parent)
        a = parent[0]
        b = parent[1]
    assert a == root0
    assert b == root1
    return

def query(roots: StackBuf(ROOT_CELLS), expected, challenges, final, bound_row):
    bits = StackBuf(DEPTH)
    hint_decompose_bits(bits, expected, DEPTH)
    index = 0
    for k in unroll(0, DEPTH):
        bit = bits[k]
        assert bit * bit == bit
        index += (2 ** k) * bit
    assert index == expected
BIND_BITS
AUTHENTICATE_TREES
    return index

def main():
    roots = StackBuf(ROOT_CELLS)
    hint_witness(roots, "roots")
    queries = HeapBuf(QUERIES)
    challenges = HeapBuf(8*TREES)
    final = HeapBuf(2)
    context = HeapBuf(4+PUBLIC_WORDS)
    a, b = fs_schedule(roots, queries, challenges, final, context)
    offset = StackBuf(1)
    hint_witness(offset, "offset")
    assert log(offset[0]) < QUERIES
BIND_START
    for j in mul_range(1, GEN ** ACTIVE):
        slot = offset[0] * j
        assert log(slot) < QUERIES
        index = query(roots, queries[slot], challenges, final, BIND_ROW)
BIND_END
    public = 1
    public[1] = result[0]
    public[GEN] = result[1]
    return
