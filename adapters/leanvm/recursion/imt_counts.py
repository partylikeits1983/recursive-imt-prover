# Canonical split for 2..64 leaves: the left subtree is the largest power of
# two strictly below n. Binary-field addition is XOR, so explicitly constrain
# the carries in the six-bit integer (n - 1) + 1.
def imt_counts(n):
    bits = StackBuf(6)
    hint_witness(bits, "split_bits")
    carry = 1
    total = 0
    left = 0
    for i in unroll(0, 6):
        bit = bits[i]
        assert bit * bit == bit
        total = total + (2 ** i) * (bit + carry)
        carry = carry * bit
        left = left + bit * (left + 2 ** i)
    assert n == total + 64 * carry
    assert left != 0
    if n == 2 * left:
        return left, left
    return left, n + left
