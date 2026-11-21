//! The privacy-pool relation shared with the original IMT client.
use anyhow::{Result, ensure};
use p3_baby_bear::BabyBear;
use p3_matrix::dense::RowMajorMatrix;
use recursive_imt_prover::binary::{
    ClientPublic, ClientWitness, IMT_DEPTH,
    tree::{Hash, NODE_DOMAIN, RECORD_DOMAIN, TAG_DOMAIN, commitment, input_tag, parent},
};

use super::{
    air::{block, lanes, public_root},
    sliced,
};

pub fn public_values(public: &ClientPublic) -> Vec<BabyBear> {
    [&public.root, &public.input_tag, &public.output_commitment]
        .into_iter()
        .flat_map(public_root)
        .collect()
}

pub fn trace(w: &ClientWitness) -> Result<(RowMajorMatrix<BabyBear>, ClientPublic)> {
    ensure!(
        w.merkle_path.len() == IMT_DEPTH,
        "incorrect record path depth"
    );
    let record = |label: &Hash, nonce: &Hash| {
        let mut payload = [0u8; 72];
        payload[..32].copy_from_slice(label);
        payload[32..64].copy_from_slice(nonce);
        payload[64..].copy_from_slice(&w.quantity.to_le_bytes());
        lanes(block(RECORD_DOMAIN, &payload))
    };
    let mut blocks = vec![record(&w.input_label, &w.input_nonce)];
    let mut digest = commitment(&w.input_label, &w.input_nonce, w.quantity);
    for (i, sibling) in w.merkle_path.iter().enumerate() {
        let (l, r) = if (w.leaf_index >> i) & 1 == 0 {
            (&digest, sibling)
        } else {
            (sibling, &digest)
        };
        let mut payload = [0u8; 64];
        payload[..32].copy_from_slice(l);
        payload[32..].copy_from_slice(r);
        blocks.push(lanes(block(NODE_DOMAIN, &payload)));
        digest = parent(l, r);
    }
    blocks.push(lanes(block(TAG_DOMAIN, &w.input_nonce)));
    blocks.push(record(&w.output_label, &w.output_nonce));
    let mut carried = [0u16; 20];
    for (slot, bytes) in carried.iter_mut().zip(
        w.input_nonce
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .chain(w.quantity.to_le_bytes().as_chunks::<2>().0.iter().copied()),
    ) {
        *slot = u16::from_le_bytes(bytes);
    }
    Ok((
        sliced::trace_blocks(&blocks, w.leaf_index, Some(&carried)),
        ClientPublic {
            root: digest,
            input_tag: input_tag(&w.input_nonce),
            output_commitment: commitment(&w.output_label, &w.output_nonce, w.quantity),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MembershipAir;
    use p3_air::check_all_constraints;
    use p3_field::PrimeCharacteristicRing;
    use recursive_imt_prover::binary::tree::Imt;

    #[test]
    fn private_path_choices_can_share_the_complete_public_statement() {
        let mut w = ClientWitness {
            input_label: [2; 32],
            input_nonce: [7; 32],
            output_label: [3; 32],
            output_nonce: [42; 32],
            quantity: 91,
            leaf_index: 0,
            merkle_path: vec![],
        };
        let leaf = commitment(&w.input_label, &w.input_nonce, w.quantity);
        let mut tree = Imt::new(IMT_DEPTH).unwrap();
        for digest in [leaf, [11; 32], leaf, [13; 32]] {
            tree.append(digest).unwrap();
        }
        let air = MembershipAir::record();
        let public = ClientPublic {
            root: tree.root(),
            input_tag: input_tag(&w.input_nonce),
            output_commitment: commitment(&w.output_label, &w.output_nonce, w.quantity),
        };
        let expected = public_values(&public);
        assert_eq!(expected.len(), 48);
        assert_ne!(tree.path(0).unwrap(), tree.path(2).unwrap());
        for index in [0, 2] {
            w.leaf_index = index;
            w.merkle_path = tree.path(index).unwrap();
            let (rows, statement) = trace(&w).unwrap();
            assert_eq!(statement, public);
            assert!(check_all_constraints(&air, &rows, &expected, Some(1)).is_ok());
        }
        w.leaf_index = 0; // The second path traversed using the first index.
        let (rows, wrong) = trace(&w).unwrap();
        assert_ne!(wrong.root, public.root);
        assert!(!check_all_constraints(&air, &rows, &expected, Some(1)).is_ok());
    }

    #[test]
    fn record_binds_all_public_data_and_private_copies() {
        let w = ClientWitness {
            input_label: [2; 32],
            input_nonce: [7; 32],
            output_label: [3; 32],
            output_nonce: [42; 32],
            quantity: 0xfedc_ba98_7654_3210,
            leaf_index: 0xba1e_2222,
            merkle_path: (0..32).map(|i| [i; 32]).collect(),
        };
        let air = MembershipAir::record();
        let (mut trace, public) = trace(&w).unwrap();
        let expected = public_values(&public);
        assert!(check_all_constraints(&air, &trace, &expected, Some(1)).is_ok());
        for offset in [0, 16, 32] {
            let mut altered = expected.clone();
            altered[offset] += BabyBear::ONE;
            assert!(!check_all_constraints(&air, &trace, &altered, Some(1)).is_ok());
        }
        // Substituting a different nonce or quantity between the record and its reuse must fail.
        for boundary in [33 * 24 * 16, 34 * 24 * 16] {
            for col in [sliced::WIDTH, sliced::WIDTH + 19] {
                let i = boundary * trace.width + col;
                trace.values[i] += BabyBear::ONE;
                assert!(!check_all_constraints(&air, &trace, &expected, Some(1)).is_ok());
                trace.values[i] -= BabyBear::ONE;
            }
        }
    }
}
