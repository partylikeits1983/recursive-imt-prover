# Leaves match the algebra page verifier's value table. A base-field value
# occupies the low word of an octic value. Padding leaves have digest zero.
def bind_value(dst, a, b):
    h = StackBuf(2)
    keccak_cells([BIND_VALUE_TAG,a,b],h)
    dst[1] = h[0]
    dst[GEN] = h[1]
    return

def bind_parent(dst, src):
    h = StackBuf(2)
    keccak_cells([BIND_NODE_TAG,src[1],src[GEN],src[GEN**2],src[GEN**3]],h)
    dst[1] = h[0]
    dst[GEN] = h[1]
    return

def bind_tree(tree, size:Const, depth:Const):
    if const(2 ** depth != size):
        start = GEN ** size
        remain = GEN ** (2 ** depth - size)
        for j in mul_range(1, remain):
            at = start * j
            tree[at*at] = 0
            tree[at*at*GEN] = 0
    src = tree
    for k in unroll(0,depth):
        dst = src * GEN ** (2 ** (1+depth-k))
        count = GEN ** (2 ** (depth-k-1))
        for j in mul_range(1, count):
            bind_parent(dst*j*j,src*j*j*j*j)
        src = dst
    return src[1],src[GEN]

def bind_unpack(cell, out:StackBuf(4)):
    bytes = StackBuf(16)
    fs_bytes(cell, bytes)
    for j in unroll(0, 4):
        out[j] = bytes[4*j] + 256*bytes[4*j+1] + 65536*bytes[4*j+2] + 16777216*bytes[4*j+3]
    return

def bind_shift(word):
    bytes = StackBuf(16)
    fs_bytes(word, bytes)
    low = 0
    high = 0
    for i in unroll(0,16-OPEN_HEAD):
        low += fs_basis(8*(i+OPEN_HEAD))*bytes[i]
    for i in unroll(0,OPEN_HEAD):
        high += fs_basis(8*i)*bytes[16-OPEN_HEAD+i]
    return low,high

def bind_challenge(challenges,dst):
    packed = StackBuf(2)
    for i in unroll(0,2):
        cell = 0
        for k in unroll(0,4):
            mont = StackBuf(2)
            hint_witness(mont,"challenge_montgomery")
            numerator = fs_power(challenges[GEN ** (4*i+k)],31,MONTGOMERY_POWER)
            q = fs_power(mont[0],32,MODULUS_POWER)
            r = fs_power(mont[1],31,GEN)
            assert numerator == q*r
            cell += fs_basis(32*k)*mont[1]
        packed[i] = cell
    bind_value(dst,packed[0],packed[1])
    return

def bind_inputs(air,pcs,context,challenges):
    aligned = HeapBuf(2*CLAIMS)
    hint_witness(aligned[0:2*CLAIMS],"typed_openings")
    if const(OPEN_HEAD != 0):
        padded = HeapBuf(2*CLAIMS+1)
        carries = HeapBuf(2*CLAIMS+1)
        carries[1] = 0
        for j in mul_range(1, GEN ** (2*CLAIMS)):
            low,high = bind_shift(aligned[j])
            padded[j] = carries[j] + low
            carries[j*GEN] = high
        padded[GEN ** (2*CLAIMS)] = carries[GEN ** (2*CLAIMS)]
        h = StackBuf(2)
        keccak_cells(padded[0:2*CLAIMS+1],h)
        assert h[0] == context[GEN ** 2]
        assert h[1] == context[GEN ** 3]
    else:
        h = StackBuf(2)
        keccak_cells(aligned[0:2*CLAIMS],h)
        assert h[0] == context[GEN ** 2]
        assert h[1] == context[GEN ** 3]
    bind_challenge(challenges,air)
    bind_challenge(challenges * GEN ** 8,air * GEN ** 2)
    bind_challenge(challenges * GEN ** 8,pcs)
    bind_challenge(challenges * GEN ** 16,pcs * GEN ** 2)
    for i in unroll(0,PUBLIC_WORDS):
        vals = StackBuf(4)
        bind_unpack(context[GEN ** (4+i)],vals)
        for j in unroll(0,4):
            bind_value(air * GEN ** (2*(2+4*i+j)),vals[j],0)
    for j in mul_range(1, GEN ** CLAIMS):
        bind_value(pcs * GEN ** 4 * j*j,aligned[j*j],aligned[j*j*GEN])
AIR_OPENINGS
    return
