@inline
def fs_basis(index: Const):
    return (2 ** (index % 64)) * (18446744073709551616 ** (index // 64))

# A digest cell encodes two binary-field limbs in their polynomial bases.
# Verify the bit decomposition before using it to permute or shift any bytes.
def fs_bytes(word, out: StackBuf(16)):
    bits = StackBuf(128)
    hint_decompose_bits(bits, word, 128)
    packed = 0
    for j in unroll(0, 16):
        byte = 0
        for k in unroll(0, 8):
            bit = bits[8*j+k]
            assert bit * bit == bit
            byte += (2 ** k) * bit
        out[j] = byte
        packed += fs_basis(8*j) * byte
    assert packed == word
    return

# Check an integer in the exponent of the primitive generator of GF(2^64).
# Exponents in the IMT-root conversion below are below 2^49.
def fs_power(value, width: Const, base):
    bits = StackBuf(38)
    hint_decompose_bits(bits, value, width)
    raw = 0
    power = 1
    weight = base
    for i in unroll(0, width):
        bit = bits[i]
        assert bit * bit == bit
        raw += (2 ** i) * bit
        power = power * (1 + bit * (1 + weight))
        weight = weight * weight
    assert raw == value
    if const(width == 31):
        if bits[30] * bits[29] * bits[28] * bits[27] == 1:
            assert raw == 2013265920
    return power

def fs_public(public_words: StackBuf(PUBLIC_WORDS), raw: StackBuf(PUBLIC_CELLS)):
    canonical = StackBuf(PUBLIC_LIMBS)
    mounted = StackBuf(PUBLIC_LIMBS)
    q = StackBuf(PUBLIC_LIMBS)
    hint_witness(canonical, "imt_limbs")
    hint_witness(mounted, "public_montgomery")
    hint_witness(q, "public_quotients")
    for j in unroll(0, PUBLIC_LIMBS):
        lhs = fs_power(canonical[j], 16, MONTGOMERY_POWER)
        quo = fs_power(q[j], 18, MODULUS_POWER)
        rem = fs_power(mounted[j], 31, GEN)
        assert lhs == quo * rem
    for i in unroll(0, PUBLIC_WORDS):
        value = 0
        for j in unroll(0, 4):
            value += fs_basis(32*j) * mounted[4*i+j]
        public_words[i] = value
    for i in unroll(0, PUBLIC_CELLS):
        value = 0
        for j in unroll(0, 8):
            value += fs_basis(16*j) * canonical[8*i+j]
        raw[i] = value
    return

# HashChallenger pops bytes from the end of its 32-byte output. Four popped
# bytes form a little-endian u32, i.e. a big-endian chunk of the digest.
def fs_words(cell, out: StackBuf(4), accept: StackBuf(4), depth: Const):
    bits = StackBuf(128)
    hint_decompose_bits(bits, cell, 128)
    packed = 0
    for j in unroll(0, 4):
        word = 0
        high = 1
        low = 0
        for k in unroll(0, 32):
            bit = bits[8*(15-4*j-k//8)+k%8]
            assert bit * bit == bit
            packed += fs_basis(8*(15-4*j-k//8)+k%8) * bit
        for k in unroll(0, depth):
            word += (2 ** k) * bits[8*(15-4*j-k//8)+k%8]
        for k in unroll(0, 27):
            low += (2 ** k) * bits[8*(15-4*j-k//8)+k%8]
        for k in unroll(27, 31):
            high = high * bits[8*(15-4*j-k//8)+k%8]
        out[j] = word
        if low == 0:
            accept[j] = 1
        else:
            accept[j] = 1 + high
    assert packed == cell
    return

def fs_accept(values, pos, word, valid):
    if pos == GEN ** 8:
        return pos
    if valid == 1:
        values[pos] = word
        return pos * GEN
    return pos

def fs_take(cell, values, pos):
    words = StackBuf(4)
    valid = StackBuf(4)
    fs_words(cell, words, valid, 31)
    for i in unroll(0, 4):
        pos = fs_accept(values, pos, words[i], valid[i])
    return pos

# The high cell supplies the first four samples. Refill the challenger if
# rejection sampling exhausted this digest before producing eight coefficients.
def fs_extension(a, b, values, pos):
    mid = fs_take(b, values, pos)
    end = fs_take(a, values, mid)
    if end == GEN ** 8:
        return a, b
    x, y = fs_refill(a, b)
    n, m = fs_extension(x, y, values, end)
    return n, m

def fs_challenge(a, b, chain_a, chain_b, coefficients):
    x, y = fs_extension(a, b, coefficients, 1)
    sealed = StackBuf(4)
    sealed[0] = chain_a
    sealed[1] = chain_b
    for i in unroll(0, 2):
        word = 0
        for j in unroll(0, 4):
            word += fs_basis(32*j) * coefficients[GEN ** (4*i+j)]
        sealed[i+2] = word
    seal = StackBuf(2)
    keccak_cells(sealed, seal)
    return x, y, seal[0], seal[1]

def fs_query_cell(cell, queries, count: Const):
    words = StackBuf(4)
    accepted = StackBuf(4)
    fs_words(cell, words, accepted, DEPTH)
    for k in unroll(0, count):
        queries[GEN ** k] = words[k]
    return
