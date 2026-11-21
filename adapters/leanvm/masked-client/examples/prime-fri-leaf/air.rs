use std::borrow::{Borrow, Cow};

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::BabyBear;
use p3_field::PrimeCharacteristicRing;
use p3_keccak_air::{
    KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, generate_trace_rows, output_limb,
};
use p3_matrix::dense::RowMajorMatrix;
use recursive_imt_prover::binary::IMT_DEPTH;
use recursive_imt_prover::binary::tree::{
    Hash, NODE_DOMAIN, PREIMAGE_DOMAIN, parent, preimage_leaf,
};

const ROOT_LIMBS: usize = 16;
const REAL_ROWS: usize = (IMT_DEPTH + 1) * NUM_ROUNDS;
pub const HEIGHT: usize = REAL_ROWS.next_power_of_two();

// One Keccak-256 rate block with legacy 0x01 padding, followed by the zero capacity.
pub(super) fn block(domain: &[u8; 16], payload: &[u8]) -> [u8; 200] {
    let mut block = [0; 200];
    block[..16].copy_from_slice(domain);
    block[16..16 + payload.len()].copy_from_slice(payload);
    block[16 + payload.len()] = 1;
    block[135] = 0x80;
    block
}

pub(super) fn lanes(bytes: [u8; 200]) -> [u64; 25] {
    let words = bytes.as_chunks::<8>().0;
    std::array::from_fn(|i| u64::from_le_bytes(words[i]))
}

pub fn public_root(root: &Hash) -> Vec<BabyBear> {
    root.as_chunks::<2>()
        .0
        .iter()
        .map(|&limb| BabyBear::from_u16(u16::from_le_bytes(limb)))
        .collect()
}

pub struct MembershipAir {
    schedule: Vec<Vec<BabyBear>>,
    sliced: bool,
    pub record: bool,
}

impl MembershipAir {
    pub fn new() -> Self {
        let mut links = BabyBear::zero_vec(HEIGHT);
        for level in 0..IMT_DEPTH {
            links[(level + 1) * NUM_ROUNDS - 1] = BabyBear::ONE;
        }
        let mut root = BabyBear::zero_vec(HEIGHT);
        root[REAL_ROWS - 1] = BabyBear::ONE;
        Self {
            schedule: vec![links, root],
            sliced: false,
            record: false,
        }
    }
    pub fn sliced() -> Self {
        Self {
            schedule: super::sliced::schedule(false),
            sliced: true,
            record: false,
        }
    }
    pub fn record() -> Self {
        Self {
            schedule: super::sliced::schedule(true),
            sliced: true,
            record: true,
        }
    }
    pub fn height(&self) -> usize {
        if self.sliced {
            super::sliced::HEIGHT
        } else {
            HEIGHT
        }
    }
    pub fn degree_bits(&self) -> usize {
        self.height().ilog2() as usize + 1
    }
}

pub fn trace(
    air: &MembershipAir,
    preimage: &Hash,
    index: u32,
    siblings: &[Hash; IMT_DEPTH],
) -> RowMajorMatrix<BabyBear> {
    let mut blocks = vec![lanes(block(PREIMAGE_DOMAIN, preimage))];
    let mut digest = preimage_leaf(preimage);
    for (level, sibling) in siblings.iter().enumerate() {
        let (left, right) = if index >> level & 1 == 0 {
            (&digest, sibling)
        } else {
            (sibling, &digest)
        };
        let mut payload = [0; 64];
        payload[..32].copy_from_slice(left);
        payload[32..].copy_from_slice(right);
        blocks.push(lanes(block(NODE_DOMAIN, &payload)));
        digest = parent(left, right);
    }
    if air.sliced {
        super::sliced::trace(&blocks, index)
    } else {
        trace_from_blocks(blocks, index)
    }
}

fn trace_from_blocks(blocks: Vec<[u64; 25]>, index: u32) -> RowMajorMatrix<BabyBear> {
    let mut trace = generate_trace_rows(blocks, 0);
    // The upstream AIR reserves a boolean export column on the last round of each
    // permutation. We use that column for the private direction of the next node.
    for (level, chunk) in trace
        .values
        .chunks_mut(NUM_ROUNDS * NUM_KECCAK_COLS)
        .take(IMT_DEPTH)
        .enumerate()
    {
        let round = &mut chunk[(NUM_ROUNDS - 1) * NUM_KECCAK_COLS..];
        let cols: &mut KeccakCols<BabyBear> = std::borrow::BorrowMut::borrow_mut(round);
        cols.export = BabyBear::from_bool(index >> level & 1 != 0);
    }
    trace
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_air::check_all_constraints;
    use p3_keccak::KeccakF;
    use p3_symmetric::Permutation;

    // Recompute the root after corrupting a fixed input byte, so rejection can
    // only come from the message constraints and not from an obsolete public root.
    fn path_with_change(change: Option<(usize, usize)>) -> (Vec<[u64; 25]>, Hash) {
        let mut blocks = Vec::new();
        let mut digest = [0; 32];
        for i in 0..=IMT_DEPTH {
            let mut bytes = if i == 0 {
                block(PREIMAGE_DOMAIN, &[19; 32])
            } else {
                let mut payload = [i as u8; 64];
                let offset = if INDEX >> (i - 1) & 1 == 0 { 0 } else { 32 };
                payload[offset..offset + 32].copy_from_slice(&digest);
                block(NODE_DOMAIN, &payload)
            };
            if let Some((hash, byte)) = change
                && hash == i
            {
                bytes[byte] ^= 1;
            }
            let state = lanes(bytes);
            blocks.push(state);
            for (dst, lane) in digest.chunks_exact_mut(8).zip(KeccakF.permute(state)) {
                dst.copy_from_slice(&lane.to_le_bytes());
            }
        }
        (blocks, digest)
    }

    const INDEX: u32 = 0xa53c_018f;

    #[test]
    fn sliced_membership_uses_every_round_and_links_each_digest() {
        use super::super::sliced;
        let air = MembershipAir::sliced();
        let (blocks, root) = path_with_change(None);
        let mut trace = sliced::trace(&blocks, INDEX);
        let public = public_root(&root);
        let report = check_all_constraints(&air, &trace, &public, Some(4));
        assert!(report.is_ok(), "{report:?}");
        // Flip a slice of the rotated state, its running accumulator, a private path
        // direction or the carried output near the last root. Each must fail.
        for (row, col) in [
            (7, 103),
            (511, sliced::WIDTH - 6),
            ((IMT_DEPTH + 1) * 24 * 16 - 1, 254),
        ] {
            let i = row * sliced::WIDTH + col;
            trace.values[i] += BabyBear::ONE;
            assert!(
                !check_all_constraints(&air, &trace, &public, Some(1)).is_ok(),
                "row {row}, column {col}"
            );
            trace.values[i] -= BabyBear::ONE;
        }
        for level in [0, 15, IMT_DEPTH - 1] {
            let end = (level + 1) * 24 * 16 - 1;
            let direction = (end + 1) * sliced::WIDTH - 1;
            let original = trace.values[direction];
            trace.values[direction] = BabyBear::ONE - original;
            assert!(
                !check_all_constraints(&air, &trace, &public, Some(1)).is_ok(),
                "level {level}"
            );
            trace.values[direction] = original;
        }
        for change in [(0, 48), (23, 15), (32, 199)] {
            let (blocks, root) = path_with_change(Some(change));
            let trace = sliced::trace(&blocks, INDEX);
            assert!(
                !check_all_constraints(&air, &trace, &public_root(&root), Some(1)).is_ok(),
                "change {change:?}"
            );
        }
    }

    #[test]
    fn padding_domains_and_each_path_direction_are_constrained() {
        let air = MembershipAir::new();
        let (blocks, root) = path_with_change(None);
        let public = public_root(&root);
        let mut trace = trace_from_blocks(blocks, INDEX);
        assert!(check_all_constraints(&air, &trace, &public, Some(1)).is_ok());
        for level in 0..IMT_DEPTH {
            let row = (level + 1) * NUM_ROUNDS - 1;
            let pos = row * NUM_KECCAK_COLS + NUM_ROUNDS; // export follows the round flags
            let original = trace.values[pos];
            trace.values[pos] = BabyBear::ONE - original;
            assert!(
                !check_all_constraints(&air, &trace, &public, Some(1)).is_ok(),
                "level {level}"
            );
            trace.values[pos] = original;
        }
        for change in [
            (0, 0),
            (0, 48),
            (0, 136),
            (16, 15),
            (32, 80),
            (32, 135),
            (32, 199),
        ] {
            let (blocks, root) = path_with_change(Some(change));
            let trace = trace_from_blocks(blocks, INDEX);
            assert!(
                !check_all_constraints(&air, &trace, &public_root(&root), Some(1)).is_ok(),
                "change {change:?}"
            );
        }
    }
}

impl BaseAir<BabyBear> for MembershipAir {
    fn width(&self) -> usize {
        if self.sliced {
            super::sliced::width(self.record)
        } else {
            NUM_KECCAK_COLS
        }
    }
    fn num_public_values(&self) -> usize {
        if self.record {
            3 * ROOT_LIMBS
        } else {
            ROOT_LIMBS
        }
    }
    fn num_periodic_columns(&self) -> usize {
        self.schedule.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<BabyBear>]> {
        Cow::Borrowed(&self.schedule)
    }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for MembershipAir {
    fn eval(&self, builder: &mut AB) {
        if self.sliced {
            return super::sliced::eval(builder, self.record);
        }
        KeccakAir {}.eval(builder);
        let main = builder.main();
        let current = main.current_slice();
        let local: &KeccakCols<AB::Var> = current.borrow();
        let next: &KeccakCols<AB::Var> = main.next_slice().borrow();
        let link: AB::Expr = builder.periodic_values()[0].into();
        let last: AB::Expr = builder.periodic_values()[1].into();
        let leaf = block(PREIMAGE_DOMAIN, &[0; 32]);
        let node = block(NODE_DOMAIN, &[0; 64]);
        // Every limb outside the private payload is fixed, including all capacity lanes.
        for (i, (&leaf, &node)) in leaf
            .as_chunks::<2>()
            .0
            .iter()
            .zip(node.as_chunks::<2>().0)
            .enumerate()
        {
            let lane = i / 4;
            if !(8..24).contains(&i) {
                builder.when_first_row().assert_eq(
                    local.preimage[lane / 5][lane % 5][i % 4],
                    AB::Expr::from_u16(u16::from_le_bytes(leaf)),
                );
            }
            if !(8..40).contains(&i) {
                builder.when(link.clone()).assert_eq(
                    next.preimage[lane / 5][lane % 5][i % 4],
                    AB::Expr::from_u16(u16::from_le_bytes(node)),
                );
            }
        }
        for i in 0..ROOT_LIMBS {
            let payload = |j: usize| next.preimage[j / 20][j / 4 % 5][j % 4];
            let left = payload(8 + i);
            let right = payload(24 + i);
            let output = current[output_limb(i)];
            builder
                .when(link.clone())
                .assert_eq(output, left + local.export * (right - left));
            let public = builder.public_values()[i];
            builder.when(last.clone()).assert_eq(output, public);
        }
    }
}
