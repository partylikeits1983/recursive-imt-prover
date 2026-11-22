//! Synthetic private record and preimage witnesses for demos and conformance tests.
use anyhow::{Result, ensure};
use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::{
    MAX_CHILDREN,
    relation::{ClientPublic, ClientWitness},
    tree::{Imt, commitment, input_tag, preimage_leaf},
};

pub fn fixtures(depth: usize, count: usize) -> Result<Vec<(ClientPublic, ClientWitness)>> {
    membership_fixtures(depth, count, false)
}

pub fn membership_fixtures(
    depth: usize,
    count: usize,
    preimage_only: bool,
) -> Result<Vec<(ClientPublic, ClientWitness)>> {
    let mut rng = StdRng::from_rng(&mut rand::rng());
    let mut tree = Imt::new(depth)?;
    let capacity = 1u64 << depth;
    ensure!(
        count > 0 && count <= MAX_CHILDREN && 2 * count as u64 <= capacity,
        "tree cannot hold users and later appends"
    );
    for _ in 0..8.min(capacity - 2 * count as u64) {
        tree.append(rng.random())?;
    }
    let mut notes = Vec::new();
    for _ in 0..count {
        let input_label = rng.random();
        let input_nonce = rng.random();
        let quantity = rng.random();
        let leaf = if preimage_only {
            preimage_leaf(&input_label)
        } else {
            commitment(&input_label, &input_nonce, quantity)
        };
        let leaf_index = tree.append(leaf)?;
        notes.push((input_label, input_nonce, quantity, leaf_index));
    }
    // Each proof uses a different later root, never its insertion root.
    let mut inputs = Vec::new();
    for (input_label, input_nonce, quantity, leaf_index) in notes {
        let output_label = rng.random();
        let output_nonce = rng.random();
        tree.append(rng.random())?;
        inputs.push((
            if preimage_only {
                ClientPublic::membership_root(tree.root())
            } else {
                ClientPublic {
                    root: tree.root(),
                    input_tag: input_tag(&input_nonce),
                    output_commitment: commitment(&output_label, &output_nonce, quantity),
                }
            },
            ClientWitness {
                input_label,
                input_nonce,
                output_label,
                output_nonce,
                quantity,
                leaf_index,
                merkle_path: tree.path(leaf_index)?,
            },
        ));
    }
    Ok(inputs)
}
