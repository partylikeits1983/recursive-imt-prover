# These words come directly from the checked row arithmetic in Montgomery encoding.
# Include the Plonky3 leaf salts and hash the exact number of bytes.
def authenticate_row(buf, trace_root: StackBuf(2), a, b):
    leaf = StackBuf(1+GROUPS+SALT_WORDS)
    leaf[0] = ROW_TAG
    for k in unroll(0, GROUPS):
        leaf[k+1] = buf[GEN ** k]
    salt = StackBuf(SALT_WORDS)
    hint_witness(salt, "salt")
    for k in unroll(0, SALT_WORDS):
        leaf[1+GROUPS+k] = salt[k]
    node = StackBuf(2)
    keccak_cells(leaf, node, len=ROW_BYTES)
    x = node[0]
    y = node[1]
    bits = StackBuf(DEPTH)
    hint_witness(bits, "query_index")
    index = 0
    for k in unroll(0, DEPTH):
        bit = bits[k]
        assert bit * bit == bit
        index += (2 ** k) * bit
        sibling = StackBuf(2)
        hint_witness(sibling, "path")
        dx = bit * (sibling[0]+x)
        dy = bit * (sibling[1]+y)
        parent = StackBuf(2)
        keccak_cells([NODE_TAG,x+dx,y+dy,sibling[0]+dx,sibling[1]+dy],parent)
        x = parent[0]
        y = parent[1]
    assert x == trace_root[0]
    assert y == trace_root[1]
    seal = StackBuf(2)
    keccak_cells([a,b,x,y,index],seal)
    return seal[0],seal[1]
