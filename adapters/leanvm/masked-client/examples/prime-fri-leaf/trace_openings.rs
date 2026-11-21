//! Replay the trace commitment from a verified multiproof as individual paths.
//! This guest authenticates salted row bytes at externally bound positions.
use std::collections::HashMap;
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

use anyhow::{Context, Result, ensure};
use p3_baby_bear::BabyBear;
use p3_field::RawDataSerializable;
use p3_uni_stark::Proof;
use recursive_imt_prover::binary::tree::{Hash, keccak};
use verifier::E;

use super::{Config, EXTENSION, NODE_TAG, ROW_TAG, SALT_FIELDS, TRACE_BATCH};

#[derive(Default)]
pub struct VerifierHashes {
    pub permutations: AtomicUsize,
    pub samples: Mutex<Vec<BabyBear>>,
    pub indices: Mutex<Vec<usize>>,
    // For each authenticated child digest, record the sibling and the side it occupied.
    parents: Mutex<HashMap<Hash, (Hash, Hash, bool)>>,
    // Invert hashes observed in native verification to recover every authenticated row,
    // including the FRI values reconstructed by folding rather than serialized by the client.
    children: Mutex<HashMap<Hash, [Hash; 2]>>,
    rows: Mutex<HashMap<Hash, Vec<u8>>>,
}

impl VerifierHashes {
    pub fn record(&self, tag: &[u8], framed: &[u8], digest: Hash) {
        self.permutations
            .fetch_add(framed.len() / 136 + 1, Ordering::Relaxed);
        if tag == NODE_TAG {
            let children = framed[tag.len()..].as_chunks::<32>().0;
            let [left, right] = children else {
                unreachable!("binary compression")
            };
            let mut parents = self.parents.lock().unwrap();
            parents.insert(*left, (digest, *right, false));
            parents.insert(*right, (digest, *left, true));
            self.children
                .lock()
                .unwrap()
                .insert(digest, [*left, *right]);
        } else if tag == ROW_TAG {
            self.rows
                .lock()
                .unwrap()
                .insert(digest, framed[tag.len()..].to_vec());
        }
    }

    pub fn opening(&self, root: Hash, index: usize, depth: usize) -> Result<(Vec<u8>, Vec<Hash>)> {
        let children = self.children.lock().unwrap();
        let mut node = root;
        let mut siblings = Vec::with_capacity(depth);
        for level in (0..depth).rev() {
            let pair = children
                .get(&node)
                .context("missing authenticated branch")?;
            let side = index >> level & 1;
            siblings.push(pair[1 - side]);
            node = pair[side];
        }
        siblings.reverse();
        let row = self
            .rows
            .lock()
            .unwrap()
            .get(&node)
            .context("missing authenticated row")?
            .clone();
        Ok((row, siblings))
    }
}

pub fn cells(bytes: &[u8]) -> Vec<E> {
    bytes
        .chunks(16)
        .map(|chunk| {
            let mut word = [0; 16];
            word[..chunk.len()].copy_from_slice(chunk);
            E::new(
                u64::from_le_bytes(word[..8].try_into().unwrap()),
                u64::from_le_bytes(word[8..].try_into().unwrap()),
            )
        })
        .collect()
}

pub fn prove(
    proof: &Proof<Config>,
    audit: &VerifierHashes,
    air: &super::MembershipAir,
    log_blowup: usize,
) -> Result<()> {
    use p3_air::BaseAir;
    let depth = air.degree_bits() + log_blowup;
    let root = proof.commitments.trace.roots()[0];
    let batch = &proof.opening_proof.1.input_openings[TRACE_BATCH];
    let count = batch.opened_values.len();
    let mut rows = Vec::with_capacity(count);
    let mut steps = Vec::with_capacity(count * depth);
    let mut seal = root;
    let row_bytes = ROW_TAG.len() + 4 * (air.width() + EXTENSION + SALT_FIELDS);
    let parents = audit.parents.lock().unwrap();
    for (row, salts) in batch.opened_values.iter().zip(&batch.opening_proof.0) {
        let bytes: Vec<_> = BabyBear::into_byte_stream(row[0].iter().chain(&salts[0]).copied())
            .into_iter()
            .collect();
        ensure!(
            bytes.len() + ROW_TAG.len() == row_bytes,
            "unexpected trace row width"
        );
        let mut digest = keccak(&[ROW_TAG.as_slice(), &bytes].concat());
        rows.push(cells(&bytes));
        let mut index = 0_u128;
        for level in 0..depth {
            let &(parent, sibling, side) = parents
                .get(&digest)
                .context("missing authenticated trace node")?;
            let mut step = cells(&sibling);
            step.push(E::new(u64::from(side), 0));
            steps.push(step);
            index |= u128::from(side) << level;
            digest = parent;
        }
        ensure!(digest == root, "path misses the trace commitment");
        seal = keccak(&[seal.as_slice(), &index.to_le_bytes()].concat());
    }
    drop(parents);
    let source = format!(
        "QUERIES = {count}\nDEPTH = {depth}\nROW_BYTES = {row_bytes}\nROW_CELLS = {}\nROW_TAG = {}\nNODE_TAG = {}\n{}",
        row_bytes.div_ceil(16),
        u128::from_le_bytes(*ROW_TAG),
        u128::from_le_bytes(*NODE_TAG),
        include_str!("trace_openings.py")
    );
    let inputs = vec![
        ("root".to_string(), vec![cells(&root)]),
        ("row".into(), rows),
        ("step".into(), steps),
    ];
    let measured = super::guest::measure(
        &source,
        &inputs,
        seal,
        &[("row", 0, 0)],
        [E::new(0, 0), E::new(1, 0)],
    )?;
    println!("leanvm_trace_authentications={count} depth={depth} {measured}");
    Ok(())
}
