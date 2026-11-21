#![no_main]
#![no_std]

use leanvm_guest::{commit, keccak::keccak256, read};

type Hash = [u64; 4];
const DEPTH: usize = 32;

const fn domain(bytes: &[u8; 16]) -> [u64; 2] {
    let (words, []) = bytes.as_chunks::<8>() else {
        unreachable!()
    };
    [u64::from_le_bytes(words[0]), u64::from_le_bytes(words[1])]
}

fn open(label: Hash, nonce: Hash, quantity: u64) -> Hash {
    let [d0, d1] = domain(b"IMT-RECORD-OPEN1");
    let [l0, l1, l2, l3] = label;
    let [n0, n1, n2, n3] = nonce;
    keccak256(&[d0, d1, l0, l1, l2, l3, n0, n1, n2, n3, quantity], 88)
}

fn parent(left: Hash, right: Hash) -> Hash {
    let [d0, d1] = domain(b"IMT-KECCAK-NODE1");
    let [l0, l1, l2, l3] = left;
    let [r0, r1, r2, r3] = right;
    keccak256(&[d0, d1, l0, l1, l2, l3, r0, r1, r2, r3], 80)
}

#[unsafe(no_mangle)]
extern "C" fn main() {
    let input_label = *read::<Hash>();
    let input_nonce = *read::<Hash>();
    let output_label = *read::<Hash>();
    let output_nonce = *read::<Hash>();
    let quantity = *read::<u64>();
    let index = *read::<u64>();
    let siblings = read::<[Hash; DEPTH]>();
    assert!(index <= u64::from(u32::MAX));

    let mut current = open(input_label, input_nonce, quantity);
    for (level, &sibling) in siblings.iter().enumerate() {
        let swap = 0u64.wrapping_sub((index >> level) & 1);
        let difference: Hash = core::array::from_fn(|i| (sibling[i] ^ current[i]) & swap);
        let left = core::array::from_fn(|i| current[i] ^ difference[i]);
        let right = core::array::from_fn(|i| sibling[i] ^ difference[i]);
        current = parent(left, right);
    }

    let [d0, d1] = domain(b"IMT-RECORD-USED1");
    let [n0, n1, n2, n3] = input_nonce;
    let tag = keccak256(&[d0, d1, n0, n1, n2, n3], 48);
    let output = open(output_label, output_nonce, quantity);
    commit(&[current, tag, output]);
}
