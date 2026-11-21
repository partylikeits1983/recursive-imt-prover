from snark_lib import *

FIELD_HELPERS

# Program and evaluation commitments use separate domains. Every path verifies
# its index as well as its leaf value. The index is carried in GEN's exponent.
def gp_path(x, y, at, depth: Const, tag: Const):
    bits = StackBuf(32)
    hint_decompose_bits_exponent(bits, at, depth)
    index = 1
    for k in unroll(0, depth):
        bit = bits[k]
        assert bit * bit == bit
        index = index * (1 + bit * (1 + GEN ** (2 ** k)))
        h = StackBuf(2)
        sibling = StackBuf(2)
        hint_witness(sibling, "gate_sibling")
        dx = bit * (x+sibling[0])
        dy = bit * (y+sibling[1])
        keccak_cells([tag,x+dx,y+dy,sibling[0]+dx,sibling[1]+dy],h)
        x = h[0]
        y = h[1]
    assert at == index
    return x, y

# Each wire stores eight canonical Montgomery residues and their powers of
# a full multiplicative-group generator in GF(2^128).
# For each byte index, look up the value and the wide-field powers. A
# triangular-number table implements exact byte multiplication using
# T(a+b)-T(a)-T(b)=a*b. Tables depend only on the field and radix.
def gp_table_group(tabs, offset:Const, scale):
    linear = HeapBuf(512)
    linear[1] = 1
    tabs[GEN ** offset] = 1
    for j in mul_range(1,GEN ** 511):
        linear[j*GEN] = linear[j]*scale
        tabs[GEN ** (offset+1)*j] = tabs[GEN ** offset*j]*linear[j]
    return linear

def gp_tables():
    tabs = HeapBuf(7000)
TABLE_CONTENTS
    return tabs

def gp_limb(tabs,dst,k:Const):
    ds = StackBuf(4)
    hint_witness(ds,"gate_bytes")
    raw = 0
    lifted = 1
    correction = 1
    for j in unroll(0,4):
        d = ds[j]
        assert log(d) < 256
        raw += (2 ** (8*j))*tabs[d]
        lifted = lifted*tabs[GEN ** (256+256*j)*d]
        correction = correction*tabs[GEN ** (4864+512*j)*d]
        dst[GEN ** (27+4*k+j)] = d
    if ds[3] == GEN ** 120:
        assert raw == 2013265920
    else:
        assert log(ds[3]) < 120
    dst[GEN ** k] = raw
    dst[GEN ** (8+k)] = lifted
    dst[GEN ** (19+k)] = correction
    return raw

def gp_decode(tabs,lo,hi,dst):
    flag = hint_witness("gate_base")
    assert flag*flag == flag
    dst[GEN ** 18] = flag
    if flag == 1:
        r = gp_limb(tabs,dst,0)
        assert r == lo
        assert hi == 0
        for k in unroll(1,8):
            dst[GEN ** k] = 0
            dst[GEN ** (8+k)] = 1
    else:
        for j in unroll(0,2):
            packed = 0
            for k in unroll(0,4):
                r = gp_limb(tabs,dst,4*j+k)
                packed += fs_basis(32*k)*r
            if const(j == 0):
                assert packed == lo
            else:
                assert packed == hi
    return

def gp_term(tabs,a,b,i:Const,j:Const):
    value = 1
    for u in unroll(0,4):
        d = a[GEN ** (27+4*i+u)]
        for v in unroll(0,4):
            e = b[GEN ** (27+4*j+v)]
            value = value*tabs[d*e*GEN ** (1280+512*(u+v))]
    return value/(a[GEN ** (19+i)]*b[GEN ** (19+j)])

def gp_load(tabs, header: StackBuf(6), table, index, chain):
    meta = StackBuf(2)
    hint_witness(meta, "gate_reference")
    value = StackBuf(2)
    hint_witness(value, "gate_value")
    item = StackBuf(2)
    keccak_cells([VALUE_TAG,value[0],value[1]],item)
    if meta[0] == 0:
        a,b = gp_path(item[0],item[1],meta[1],VALUE_DEPTH,VALUE_NODE)
        assert a == header[0]
        assert b == header[1]
    else:
        assert meta[0] == 1
        a,b = gp_path(item[0],item[1],meta[1],INPUT_DEPTH,VALUE_NODE)
        assert a == header[2]
        assert b == header[3]
    dst = table * index ** 64
    gp_decode(tabs,value[0],value[1],dst)
    dst[GEN ** 16] = value[0]
    dst[GEN ** 17] = value[1]
    h = StackBuf(2)
    keccak_cells([chain[1],chain[GEN],meta[0],meta[1]],h)
    chain[GEN ** 2] = h[0]
    chain[GEN ** 3] = h[1]
    return

def gp_same(left,right):
    assert left[GEN ** 16] == right[GEN ** 16]
    assert left[GEN ** 17] == right[GEN ** 17]
    return

def gp_linear(left,right,out,sub:Const):
    for k in unroll(0,8):
        a = left[GEN ** (8+k)]
        b = right[GEN ** (8+k)]
        c = out[GEN ** (8+k)]
        if const(sub == 1):
            product = c*b
            assert (product+a) * (product+a*WIDE_MODULUS) == 0
        else:
            product = a*b
            assert (product+c) * (product+c*WIDE_MODULUS) == 0
    return

def gp_mod(product, out, k:Const, inverse:Const):
    q = hint_witness("gate_quotient")
    if const(inverse == 1):
        if const(k == 0):
            remainder = WIDE_R2
        else:
            remainder = 1
    else:
        remainder = out[GEN ** (8+k)]
        for j in unroll(0,32):
            remainder = remainder*remainder
    assert product*WIDE_BIAS == fs_power(q,38,WIDE_MODULUS)*remainder
    return

def gp_scalar(tabs, left,right,out,inverse:Const):
    if right[GEN ** 18] == 1:
        v = gp_term(tabs,left,right,0,0)
        gp_mod(v,out,0,inverse)
        if const(inverse == 0):
            for k in unroll(1,8):
                assert out[GEN ** (8+k)] == 1
    else:
        for k in unroll(0,8):
            v = gp_term(tabs,left,right,0,k)
            gp_mod(v,out,k,inverse)
    return

def gp_product(tabs,left,right,out,inverse:Const):
    if left[GEN ** 18] == 1:
        gp_scalar(tabs,left,right,out,inverse)
        return
    if right[GEN ** 18] == 1:
        gp_scalar(tabs,right,left,out,inverse)
        return
    for k in unroll(0,8):
        low = 1
        wrapped = 1
        for j in unroll(0,8):
            term = gp_term(tabs,left,right,j,(k+8-j)%8)
            if const(j // (k+1) == 0):
                low = low*term
            else:
                wrapped = wrapped*term
        gp_mod(low*(wrapped ** 11),out,k,inverse)
    return

def gp_gate(tabs,table, bound, chain):
    op = StackBuf(6)
    hint_witness(op, "gate")
    assert log(op[1]) < log(bound)
    assert log(op[2]) < log(bound)
    assert log(op[3]) < log(bound)
    a = table * op[1] ** 64
    b = table * op[2] ** 64
    out = table * op[3] ** 64
    if op[0] == 0:
        gp_same(a,out)
    else:
        if op[0] == 1:
            assert out[GEN ** 16] == op[4]
            assert out[GEN ** 17] == op[5]
        else:
            if op[0] == 2:
                gp_linear(a,b,out,0)
            else:
                if op[0] == 3:
                    gp_linear(a,b,out,1)
                else:
                    if op[0] == 4:
                        gp_product(tabs,a,b,out,0)
                    else:
                        if op[0] == 5:
                            gp_product(tabs,a,out,out,1)
                        else:
                            assert op[0] == 6
                            gp_same(a,b)
                            assert out[GEN ** 16] == 0
                            assert out[GEN ** 17] == 0
    h = StackBuf(2)
    keccak_cells([chain[1],chain[GEN],op[0],op[1],op[2],op[3],op[4],op[5]],h)
    chain[GEN ** 2] = h[0]
    chain[GEN ** 3] = h[1]
    return

def main():
    # wire root, input root, page number in the exponent, reference count in the exponent
    header = StackBuf(6)
    hint_witness(header,"gate_header")
    n = header[5]
    assert log(n) < MAX_REFS+1
    assert n != 1
    tabs = gp_tables()
    table = HeapBuf(64*MAX_REFS)
    chain = HeapBuf(2*(MAX_REFS+PAGE+1))
    chain[1] = PAGE_TAG
    chain[GEN] = n
    for j in mul_range(1,n):
        gp_load(tabs,header,table,j,chain*j*j)
    for j in mul_range(1,GEN ** PAGE):
        gp_gate(tabs,table,n,chain*n*n*j*j)
    a,b = gp_path(chain[n*n*GEN ** (2*PAGE)],chain[n*n*GEN ** (2*PAGE+1)],header[4],PAGE_DEPTH,PROGRAM_NODE)
    assert a == PROGRAM0
    assert b == PROGRAM1
    public_digest = StackBuf(2)
    keccak_cells([STATEMENT_TAG,a,b,header[0],header[1],header[2],header[3],header[4]],public_digest)
    public = 1
    public[1] = public_digest[0]
    public[GEN] = public_digest[1]
    return
