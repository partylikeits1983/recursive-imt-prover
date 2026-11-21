# The same bytecode proves one verifier task, joins contiguous tasks of a
# single client, or joins verified clients. Intermediate tasks use count zero.
def bb_task_id(m0,m1,start,size):
    out = StackBuf(2)
    keccak_cells([BB_TASK_TAG,m0,m1,start,size],out)
    return out[0],out[1]

def bb_manifest():
    m = HeapBuf(12)
    hint_witness(m[0:12],"bb_manifest")
    h = StackBuf(2)
    keccak_cells([BB_MANIFEST_TAG,m[1],m[GEN],m[GEN**2],m[GEN**3],m[GEN**4],m[GEN**5],m[GEN**6],m[GEN**7],m[GEN**8],m[GEN**9],m[GEN**10],m[GEN**11]],h)
    return m,h[0],h[1]

def bb_page_expected(p0,p1,w0,w1,i0,i1,page):
    h = StackBuf(2)
    keccak_cells([BB_PAGE_TAG,p0,p1,w0,w1,i0,i1,page],h)
    return h[0],h[1]

def bb_job(m,kind,index):
    if kind == 0:
        assert index == 1
        x,y = bb_bind_main()
        h = StackBuf(2)
        keccak_cells([BB_BIND_TAG,m[1],m[GEN],m[GEN**2],m[GEN**3],m[GEN**4],m[GEN**5],m[GEN**6],m[GEN**7]],h)
        assert x == h[0]
        assert y == h[1]
        return 1
    if kind == 1:
        assert log(index) < BB_QUERIES
        x,y = bb_fold_main()
        h = StackBuf(2)
        keccak_cells([BB_QUERY_TAG,m[1],m[GEN],m[GEN**2],m[GEN**3],index,1],h)
        assert x == h[0]
        assert y == h[1]
        return index*GEN
    if kind == 2:
        assert log(index) < BB_AIR_PAGES
        x,y = bb_air_main()
        a,b = bb_page_expected(BB_A0,BB_A1,m[GEN**8],m[GEN**9],m[GEN**4],m[GEN**5],index)
        assert x == a
        assert y == b
        return index*GEN ** (1+BB_QUERIES)
    assert kind == 3
    assert log(index) < BB_OPEN_PAGES
    x,y = bb_open_main()
    a,b = bb_page_expected(BB_O0,BB_O1,m[GEN**10],m[GEN**11],m[GEN**6],m[GEN**7],index)
    assert x == a
    assert y == b
    return index*GEN ** (1+BB_QUERIES+BB_AIR_PAGES)

def bb_verify_pair(seed:StackBuf(2),pair:StackBuf(4),lc,rc,defer):
    tabs = exponent_tables()
    child_pi = HeapBuf(4)
    fresh = HeapBuf(2*DEFER_SIZE)
    carried = HeapBuf(2*DEFER_STMT_CELLS)
    for i in unroll(0,2):
        xc = GEN ** i
        cc = carried * xc ** DEFER_STMT_CELLS
        hint_witness(cc[0:DEFER_STMT_CELLS],"child_defer")
        if const(i == 0):
            child_count = lc
        else:
            child_count = rc
        a,b = statement_digest(seed[0],seed[1],pair[2*i],pair[2*i+1],child_count,0,0,0,cc)
        child_pi[xc*xc] = a
        child_pi[xc*xc*GEN] = b
        verify_sub(a,b,seed[0],seed[1],tabs,fresh*xc**DEFER_SIZE)
    aggregate_claims(GEN ** 2,child_pi,fresh,carried,defer,tabs*GEN ** WIN_TAB_AT)
    return

def bb_internal(seed:StackBuf(2),defer):
    m,h0,h1 = bb_manifest()
    span = StackBuf(3)
    hint_witness(span,"bb_span")
    start = span[0]
    left = span[1]
    right = span[2]
    assert log(start) < BB_TOTAL
    assert log(left) < BB_TOTAL+1
    assert log(right) < BB_TOTAL+1
    assert left != 1
    assert right != 1
    size = left*right
    assert log(start*size) < BB_TOTAL+1
    a,b = bb_task_id(h0,h1,start,left)
    c,d = bb_task_id(h0,h1,start*left,right)
    pair = StackBuf(4)
    pair[0] = a
    pair[1] = b
    pair[2] = c
    pair[3] = d
    bb_verify_pair(seed,pair,0,0,defer)
    if size == GEN ** BB_TOTAL:
        assert start == 1
        return m[1],m[GEN],1
    u,v = bb_task_id(h0,h1,start,size)
    return u,v,0

def bb_application(seed:StackBuf(2),defer,n):
    left,right = imt_counts(n)
    pair = StackBuf(4)
    hint_witness(pair,"child_digests")
    u,v = imt_hash_pair(pair[0],pair[1],pair[2],pair[3],left,right)
    bb_verify_pair(seed,pair,left,right,defer)
    return u,v,n

def bb_node(seed:StackBuf(2),defer,n):
    mode = hint_witness("bb_mode")
    if mode == 0:
        m,h0,h1 = bb_manifest()
        kind = hint_witness("bb_kernel")
        index = hint_witness("bb_index")
        start = bb_job(m,kind,index)
        a,b = bb_task_id(h0,h1,start,GEN)
        for j in unroll(0,BYTECODE_VARS):
            defer[GEN ** j] = 0
        leaf_value = hint_witness("leaf_defer")
        defer[GEN ** DEFER_STMT_BC_VALUE] = leaf_value
        return a,b,0
    if mode == 1:
        u,v,c = bb_internal(seed,defer)
        return u,v,c
    assert mode == 2
    u,v,c = bb_application(seed,defer,n)
    return u,v,c

def main():
    seed = StackBuf(2)
    hint_witness(seed,"fs_seed")
    n = hint_witness("count")
    defer = HeapBuf(DEFER_STMT_CELLS)
    a,b,c = bb_node(seed,defer,n)
    assert n == c
    h0,h1 = statement_digest(seed[0],seed[1],a,b,c,0,0,0,defer)
    public = 1
    public[1] = h0
    public[GEN] = h1
    return
