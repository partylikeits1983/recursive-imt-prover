from snark_lib import *

def check_row(root0, root1):
    row = StackBuf(ROW_CELLS)
    row[0] = ROW_TAG
    hint_witness(row[1:ROW_CELLS], "row")
    digest = StackBuf(2)
    keccak_cells(row, digest, len=ROW_BYTES)
    a = digest[0]
    b = digest[1]
    index = 0
    for level in unroll(0, DEPTH):
        step = StackBuf(3)
        hint_witness(step, "step")
        side = step[2]
        assert side * side == side
        index = index + (2 ** level) * side
        x = side * (step[0] + a)
        y = side * (step[1] + b)
        parent = StackBuf(2)
        keccak_cells([NODE_TAG, a + x, b + y, step[0] + x, step[1] + y], parent)
        a = parent[0]
        b = parent[1]
    assert a == root0
    assert b == root1
    return index

def main():
    root = StackBuf(2)
    hint_witness(root, "root")
    chain = HeapBuf(2 * (QUERIES + 1))
    chain[1] = root[0]
    chain[GEN] = root[1]
    for j in mul_range(1, GEN ** QUERIES):
        position = check_row(root[0], root[1])
        seal = StackBuf(2)
        keccak_cells([chain[j*j], chain[j*j*GEN], position], seal)
        chain[j*j*GEN*GEN] = seal[0]
        chain[j*j*GEN*GEN*GEN] = seal[1]
    public = 1
    public[1] = chain[GEN ** (2 * QUERIES)]
    public[GEN] = chain[GEN ** (2 * QUERIES + 1)]
    return
