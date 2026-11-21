
def fs_schedule(roots: StackBuf(ROOT_CELLS), queries, challenges, final, context):
    public_words = StackBuf(PUBLIC_WORDS)
    raw = StackBuf(PUBLIC_CELLS)
    fs_public(public_words, raw)
    x, y = fs_statement_id(RAW_ARGS)
    context[1] = x
    context[GEN] = y
    for i in unroll(0, PUBLIC_WORDS):
        context[GEN ** (4+i)] = public_words[i]
    for i in unroll(0, TREES):
        h = StackBuf(2)
        keccak_cells([x,y,roots[2*i],roots[2*i+1]], h)
        x = h[0]
        y = h[1]
    a, b = fs_initial(roots[2],roots[3],PUBLIC_ARGS)
    a, b, x, y = fs_challenge(a,b,x,y,challenges)
    a, b = fs_ood(a,b,roots[4],roots[5],roots[0],roots[1])
    a, b, x, y = fs_challenge(a,b,x,y,challenges * GEN ** 8)
    a, b, o0, o1 = fs_batch(a,b)
    context[GEN ** 2] = o0
    context[GEN ** 3] = o1
    opened = StackBuf(2)
    keccak_cells([x,y,o0,o1],opened)
    a, b, x, y = fs_challenge(a,b,opened[0],opened[1],challenges * GEN ** 16)
    for i in unroll(3, TREES):
        if const(i == 3):
            a, b = fs_first_fold(a,b,roots[2*i],roots[2*i+1])
        else:
            a, b = fs_fold(a,b,roots[2*i],roots[2*i+1])
        a, b, x, y = fs_challenge(a,b,x,y,challenges * GEN ** (8*i))
    last = StackBuf(2)
    hint_witness(last, "fs_final")
    final[1] = last[0]
    final[GEN] = last[1]
    a, b = fs_fold(a,b,last[0],last[1])
    checkpoint = StackBuf(2)
    keccak_cells([x,y,last[0],last[1]],checkpoint)
FS_QUERIES
    return checkpoint[0], checkpoint[1]
