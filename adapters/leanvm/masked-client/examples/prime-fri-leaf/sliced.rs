//! Four bit positions of all 25 lanes per row. Rotated bits are matched by
//! equality of four packed 16-bit limbs per lane over the course of a round.
use p3_air::{AirBuilder, WindowAccess};
use p3_baby_bear::BabyBear as F;
use p3_field::PrimeCharacteristicRing;
use p3_keccak_air::{NUM_ROUNDS, RC};
use p3_matrix::dense::RowMajorMatrix;
use recursive_imt_prover::binary::{
    IMT_DEPTH,
    tree::{NODE_DOMAIN, PREIMAGE_DOMAIN, RECORD_DOMAIN, TAG_DOMAIN},
};

const BITS: usize = 4;
const SLICES: usize = 64 / BITS;
const HASH_ROWS: usize = NUM_ROUNDS * SLICES;
const REAL_ROWS: usize = (IMT_DEPTH + 1) * HASH_ROWS;
pub const HEIGHT: usize = REAL_ROWS.next_power_of_two();
const ROT: [usize; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
fn pi(i: usize) -> usize {
    i / 5 + 5 * ((2 * (i % 5) + 3 * (i / 5)) % 5)
}
// A and B store Boolean lane slices before theta and after rho/pi.
const B: usize = 25 * BITS;
const PARITY: usize = B + 25 * BITS;
const CARRY: usize = PARITY + 5 * BITS;
const WRAP: usize = CARRY + 5;
// The queue holds four 16-bit limbs per lane. Consume the input limb a
// nibble at a time and push the completed chi/iota output limb at the tail.
const STATE: usize = WRAP + 5;
const OUTPUT: usize = STATE + 25 * 4;
// Differences of the rotated theta and supplied B bits, packed by limb. Each
// 16-bit sum lies strictly below BabyBear, so equality checks the exact bits.
const ROTATION: usize = OUTPUT + 25;
const SIDE: usize = ROTATION + 25 * 4;
pub const WIDTH: usize = SIDE + 1;

// The first 64 short periodic columns pack a bit into one 16-bit limb after rotation.
const FIRST: usize = 64;
const LAST: usize = 65;
const WORD_END: usize = 66;
const WORD_WEIGHT: usize = 67;
const LINK: usize = 68;
const ROOT: usize = 69;
const IOTA: usize = 70;
const TAG_START: usize = IOTA + BITS;
const REPLACEMENT_START: usize = TAG_START + 1;
const REPLACEMENT_END: usize = TAG_START + 2;
const CARRIED_LIMBS: usize = 20; // input nonce (16 u16s), then quantity (4 u16s)

pub fn width(record: bool) -> usize {
    WIDTH + if record { CARRIED_LIMBS } else { 0 }
}

pub fn schedule(record: bool) -> Vec<Vec<F>> {
    let mut cols = (0..64)
        .map(|offset| {
            (0..SLICES)
                .map(|s| {
                    let z = (s * BITS + offset) % 64;
                    F::from_u32(if z < 16 { 1 << z } else { 0 })
                })
                .collect()
        })
        .collect::<Vec<_>>();
    cols.push((0..SLICES).map(|s| F::from_bool(s == 0)).collect());
    cols.push((0..SLICES).map(|s| F::from_bool(s + 1 == SLICES)).collect());
    cols.push((0..4).map(|s| F::from_bool(s == 3)).collect());
    cols.push((0..4).map(|s| F::from_u32(1 << (BITS * s))).collect());
    cols.push(
        (0..HEIGHT)
            .map(|i| F::from_bool((i + 1) % HASH_ROWS == 0 && i + 1 < REAL_ROWS))
            .collect(),
    );
    cols.push(
        (0..HEIGHT)
            .map(|i| F::from_bool(i + 1 == REAL_ROWS))
            .collect(),
    );
    for k in 0..BITS {
        cols.push(
            (0..HEIGHT)
                .map(|i| {
                    F::from_bool(
                        (RC[i / SLICES % NUM_ROUNDS] >> (BITS * (i % SLICES) + k)) & 1 != 0,
                    )
                })
                .collect(),
        );
    }
    if record {
        for row in [
            REAL_ROWS - 1,
            REAL_ROWS + HASH_ROWS - 1,
            REAL_ROWS + 2 * HASH_ROWS - 1,
        ] {
            let mut selector = F::zero_vec(HEIGHT);
            selector[row] = F::ONE;
            cols.push(selector);
        }
    }
    cols
}

pub fn trace(blocks: &[[u64; 25]], index: u32) -> RowMajorMatrix<F> {
    trace_blocks(blocks, index, None)
}

pub(super) fn trace_blocks(
    blocks: &[[u64; 25]],
    index: u32,
    carried: Option<&[u16; CARRIED_LIMBS]>,
) -> RowMajorMatrix<F> {
    assert_eq!(
        blocks.len(),
        IMT_DEPTH + if carried.is_some() { 3 } else { 1 }
    );
    let width = width(carried.is_some());
    let mut data = F::zero_vec(HEIGHT * width);
    let mut state = [0u64; 25];
    for (round, rows) in data.chunks_exact_mut(SLICES * width).enumerate() {
        if round % NUM_ROUNDS == 0
            && let Some(block) = blocks.get(round / NUM_ROUNDS)
        {
            state = *block;
        }
        let c: [u64; 5] = std::array::from_fn(|x| (0..5).fold(0, |v, y| v ^ state[x + 5 * y]));
        let theta: [u64; 25] =
            std::array::from_fn(|i| state[i] ^ c[(i + 4) % 5] ^ c[(i + 1) % 5].rotate_left(1));
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[pi(i)] = theta[i].rotate_left(ROT[i] as u32);
        }
        let mut output: [u64; 25] = std::array::from_fn(|i| {
            let y = i / 5 * 5;
            b[i] ^ (!b[y + (i + 1) % 5] & b[y + (i + 2) % 5])
        });
        output[0] ^= RC[round % NUM_ROUNDS];
        let mut delta = [[F::ZERO; 4]; 25];
        for (s, row) in rows.chunks_exact_mut(width).enumerate() {
            if let Some(limbs) = carried {
                for (cell, limb) in row[WIDTH..].iter_mut().zip(limbs) {
                    *cell = F::from_u16(*limb);
                }
            }
            let z = s * BITS;
            for x in 0..5 {
                row[CARRY + x] = F::from_bool(c[x] >> ((z + 63) % 64) & 1 != 0);
                row[WRAP + x] = F::from_bool(c[x] >> 63 != 0);
                for k in 0..BITS {
                    row[PARITY + x * BITS + k] = F::from_bool(c[x] >> (z + k) & 1 != 0);
                }
            }
            for i in 0..25 {
                let dest = pi(i);
                row[ROTATION + 4 * dest..ROTATION + 4 * dest + 4].copy_from_slice(&delta[dest]);
                let limb = z / 16;
                for j in 0..4 {
                    let word = limb + j;
                    let source = if word < 4 { state[i] } else { output[i] };
                    let value = (source >> (16 * (word % 4))) as u16;
                    row[STATE + 4 * i + j] =
                        F::from_u16(if j == 0 { value >> (z % 16) } else { value });
                }
                row[OUTPUT + i] =
                    F::from_u16((output[i] >> (16 * limb)) as u16 & ((1u16 << (z % 16)) - 1));
                for k in 0..BITS {
                    let at = z + k;
                    let to = (at + ROT[i]) % 64;
                    row[BITS * i + k] = F::from_bool(state[i] >> at & 1 != 0);
                    row[B + BITS * i + k] = F::from_bool(b[i] >> at & 1 != 0);
                    if theta[i] >> at & 1 != 0 {
                        delta[dest][to / 16] += F::from_u32(1 << (to % 16));
                    }
                    if b[dest] >> at & 1 != 0 {
                        delta[dest][at / 16] -= F::from_u32(1 << (at % 16));
                    }
                }
            }
            if s + 1 == SLICES && (round + 1) % NUM_ROUNDS == 0 && round / NUM_ROUNDS < IMT_DEPTH {
                row[SIDE] = F::from_bool(index >> (round / NUM_ROUNDS) & 1 != 0);
            }
        }
        debug_assert!(delta.iter().flatten().all(|&v| v == F::ZERO));
        state = output;
    }
    RowMajorMatrix::new(data, width)
}

pub fn eval<AB: AirBuilder<F = F>>(ab: &mut AB, record: bool) {
    let main = ab.main();
    let a = main.current_slice();
    let n = main.next_slice();
    let sched: Vec<AB::Expr> = ab.periodic_values().iter().map(|v| (*v).into()).collect();
    let first = &sched[FIRST];
    let last = &sched[LAST];
    let end = &sched[WORD_END];
    let link = &sched[LINK];
    let root = &sched[ROOT];
    let continuing = AB::Expr::ONE - last.clone();
    let inside = AB::Expr::ONE - end.clone();
    // After the last padding row the trace wraps to the first leaf input.
    let mut boundary = link.clone();
    if record {
        boundary += sched[TAG_START].clone() + sched[REPLACEMENT_START].clone();
        for k in 0..CARRIED_LIMBS {
            ab.when_transition().assert_eq(a[WIDTH + k], n[WIDTH + k]);
            // The first preimage is domain || input label || input nonce || quantity.
            ab.when_first_row()
                .assert_eq(a[WIDTH + k], a[STATE + 24 + k]);
            if k < 16 {
                ab.when(sched[TAG_START].clone())
                    .assert_eq(n[STATE + 8 + k], a[WIDTH + k]);
            } else {
                ab.when(sched[REPLACEMENT_START].clone())
                    .assert_eq(n[STATE + 24 + k], a[WIDTH + k]);
            }
        }
    }
    let shift = (end.clone() - boundary) * ab.is_transition();
    let one = AB::Expr::ONE;
    for x in 0..5 {
        for k in 0..BITS {
            let c = a[PARITY + BITS * x + k];
            ab.assert_bool(c);
            let sum = (0..5)
                .map(|y| a[BITS * (x + 5 * y) + k].into())
                .sum::<AB::Expr>()
                - c;
            // The number of set bits minus its parity is 0, 2, or 4.
            ab.assert_zero(sum.clone() * (sum.clone() - F::TWO) * (sum - F::from_u8(4)));
        }
        ab.when(first.clone()).assert_eq(a[CARRY + x], a[WRAP + x]);
        ab.when(continuing.clone())
            .assert_eq(n[WRAP + x], a[WRAP + x]);
        ab.when(continuing.clone())
            .assert_eq(n[CARRY + x], a[PARITY + BITS * x + BITS - 1]);
        ab.when(last.clone())
            .assert_eq(a[WRAP + x], a[PARITY + BITS * x + BITS - 1]);
    }
    ab.assert_bool(a[SIDE]);
    let record_block = super::air::block(RECORD_DOMAIN, &[0; 72]);
    let tag_block = super::air::block(TAG_DOMAIN, &[0; 32]);
    let leaf = if record {
        record_block
    } else {
        super::air::block(PREIMAGE_DOMAIN, &[0; 32])
    };
    let parent = super::air::block(NODE_DOMAIN, &[0; 64]);
    for i in 0..25 {
        let x = i % 5;
        let y = i / 5 * 5;
        let dest = pi(i);
        let mut nibble = AB::Expr::ZERO;
        let mut chi = AB::Expr::ZERO;
        let mut rotated: [AB::Expr; 4] = std::array::from_fn(|_| AB::Expr::ZERO);
        for k in 0..BITS {
            let v = a[BITS * i + k];
            ab.assert_bool(v);
            let b: AB::Expr = a[B + BITS * i + k].into();
            ab.assert_bool(b.clone());
            let prev = if k == 0 {
                a[CARRY + (x + 1) % 5]
            } else {
                a[PARITY + BITS * ((x + 1) % 5) + k - 1]
            };
            let t: AB::Expr = v.into();
            let theta = t.xor3(&a[PARITY + BITS * ((x + 4) % 5) + k].into(), &prev.into());
            let b1 = a[B + BITS * (y + (x + 1) % 5) + k];
            let b2 = a[B + BITS * (y + (x + 2) % 5) + k];
            let mut out = b.xor(&((one.clone() - b1) * b2));
            if i == 0 {
                out = out.xor(&sched[IOTA + k]);
            }
            nibble += v * F::from_u32(1 << k);
            chi += out * F::from_u32(1 << k);
            let b_dest = a[B + BITS * dest + k];
            for (j, d) in rotated.iter_mut().enumerate() {
                let offset = k + 64 - 16 * j;
                *d += theta.clone() * sched[(offset + ROT[i]) % 64].clone()
                    - sched[offset % 64].clone() * b_dest;
            }
        }
        for (j, d) in rotated.into_iter().enumerate() {
            let col = ROTATION + 4 * dest + j;
            ab.when(first.clone()).assert_zero(a[col]);
            let accumulated = a[col] + d;
            ab.when(continuing.clone())
                .assert_eq(n[col], accumulated.clone());
            ab.when(last.clone()).assert_zero(accumulated);
        }
        let p = STATE + 4 * i;
        let out = a[OUTPUT + i] + chi * sched[WORD_WEIGHT].clone();
        ab.when_first_row().assert_zero(a[OUTPUT + i]);
        ab.when(end.clone()).assert_zero(n[OUTPUT + i]);
        ab.when(inside.clone())
            .assert_eq(n[OUTPUT + i], out.clone());
        ab.when(inside.clone())
            .assert_eq(a[p] - nibble.clone(), n[p] * F::from_u8(16));
        ab.when(end.clone()).assert_eq(a[p], nibble);
        for j in 0..4 {
            if j > 0 {
                ab.when(inside.clone()).assert_eq(n[p + j], a[p + j]);
            }
            let produced: AB::Expr = if j == 3 {
                out.clone()
            } else {
                a[p + j + 1].into()
            };
            ab.when(shift.clone()).assert_eq(n[p + j], produced.clone());
            let word = 4 * i + j;
            let constant = |block: &[u8; 200]| {
                F::from_u16(u16::from_le_bytes([block[2 * word], block[2 * word + 1]]))
            };
            if record {
                if !(8..24).contains(&word) {
                    ab.when(sched[TAG_START].clone())
                        .assert_eq(n[p + j], constant(&tag_block));
                }
                if !(8..44).contains(&word) {
                    ab.when(sched[REPLACEMENT_START].clone())
                        .assert_eq(n[p + j], constant(&record_block));
                }
            }
            if !(8..if record { 44 } else { 24 }).contains(&word) {
                ab.when_first_row().assert_eq(a[p + j], constant(&leaf));
            }
            if !(8..40).contains(&word) {
                ab.when(link.clone()).assert_eq(n[p + j], constant(&parent));
            }
            if word < 16 {
                let left = n[STATE + 8 + word];
                let right = n[STATE + 24 + word];
                ab.when(link.clone())
                    .assert_eq(produced.clone(), left + a[SIDE] * (right - left));
                let public = ab.public_values()[word];
                ab.when(root.clone()).assert_eq(produced.clone(), public);
                if record {
                    for (selector, offset) in [(REPLACEMENT_START, 16), (REPLACEMENT_END, 32)] {
                        let expected = ab.public_values()[offset + word];
                        ab.when(sched[selector].clone())
                            .assert_eq(produced.clone(), expected);
                    }
                }
            }
        }
    }
}
