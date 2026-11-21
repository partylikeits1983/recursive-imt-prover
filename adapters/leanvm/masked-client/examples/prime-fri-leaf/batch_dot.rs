//! Reuse the same checked windows of each weight over all native FRI queries.
use anyhow::{Context, Result, ensure};
use p3_baby_bear::BabyBear;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32};
use recursive_imt_prover::binary::tree::keccak;
use std::time::Duration;
use verifier::E;

use super::{
    Challenge, EXTENSION, NODE_TAG, ROW_TAG, SALT_FIELDS, guest,
    row_dot::{GEN, P, digits, program},
    trace_openings::{VerifierHashes, cells},
};

pub fn prove(queries: &[Vec<Vec<BabyBear>>], weights: &[Challenge], chunk: usize) -> Result<()> {
    let rows = queries
        .iter()
        .map(|q| {
            ensure!(
                q.len() == 1 && q[0].len() >= weights.len(),
                "unexpected queried row shape"
            );
            Ok(&q[0][..weights.len()])
        })
        .collect::<Result<Vec<_>>>()?;
    let mut totals = vec![Challenge::ZERO; rows.len()];
    let mut cycles = 0;
    let mut time = Duration::ZERO;
    for (i, window) in weights.chunks(chunk).enumerate() {
        let start = i * chunk;
        let part = rows
            .iter()
            .map(|row| &row[start..start + window.len()])
            .collect::<Vec<_>>();
        let (measured, values) = prove_chunk(&part, window, None)?;
        for (total, v) in totals.iter_mut().zip(values) {
            *total += v;
        }
        cycles += measured.cycles;
        time += measured.elapsed;
        println!(
            "leanvm_batched_row_dots={} columns={} offset={start} extension_limbs={EXTENSION} {measured}",
            rows.len(),
            window.len()
        );
    }
    for (row, total) in rows.iter().zip(totals) {
        let expected: Challenge = row.iter().zip(weights).map(|(&a, &w)| w * a).sum();
        ensure!(expected == total, "recombined row sum mismatch");
    }
    if chunk < weights.len() {
        println!(
            "verified_row_dot_chunks={} rows={} columns={} total_instructions={cycles} sum_guest_proving={time:.3?}",
            weights.len().div_ceil(chunk),
            rows.len(),
            weights.len()
        );
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct Authentication<'a> {
    pub audit: &'a VerifierHashes,
    pub root: [u8; 32],
    pub depth: usize,
    pub indices: &'a [usize],
}

pub fn prove_authenticated(
    queries: &[Vec<Vec<BabyBear>>],
    weights: &[Challenge],
    auth: Authentication<'_>,
    rows_per_guest: Option<usize>,
) -> Result<()> {
    // The sliced AIR's salted row payload starts its salts on a four-word boundary.
    ensure!(
        weights.len().is_multiple_of(4),
        "expected aligned full trace rows"
    );
    let rows = queries
        .iter()
        .map(|q| {
            ensure!(
                q.len() == 1 && q[0].len() == weights.len(),
                "wrong authenticated row width"
            );
            Ok(q[0].as_slice())
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(auth.indices.len() == rows.len(), "query count mismatch");
    let chunk = rows_per_guest.unwrap_or(rows.len());
    ensure!(
        chunk > 0 && chunk <= rows.len(),
        "invalid number of queries per guest"
    );
    let mut time = Duration::ZERO;
    let mut cycles = 0;
    for (group, indices) in rows.chunks(chunk).zip(auth.indices.chunks(chunk)) {
        let (measured, _) = prove_chunk(group, weights, Some(Authentication { indices, ..auth }))?;
        println!(
            "leanvm_authenticated_row_dots={} columns={} {measured}",
            group.len(),
            weights.len()
        );
        time += measured.elapsed;
        cycles += measured.cycles;
    }
    if chunk < rows.len() {
        println!(
            "verified_authenticated_chunks={} rows={} total_instructions={cycles} sum_guest_proving={time:.3?}",
            rows.len().div_ceil(chunk),
            rows.len()
        );
    }
    Ok(())
}

fn prove_chunk(
    rows: &[&[BabyBear]],
    weights: &[Challenge],
    auth: Option<Authentication<'_>>,
) -> Result<(guest::Measurement, Vec<Challenge>)> {
    let groups = weights.len().div_ceil(4);
    // The committed row bytes contain the field implementation's Montgomery residues.
    // Moving the inverse Montgomery factor into every weight leaves the field dot product unchanged.
    let scale = if auth.is_some() {
        BabyBear::from_u32(BabyBear::ONE.to_unique_u32()).inverse()
    } else {
        BabyBear::ONE
    };
    let mut weight_hints = Vec::new();
    let mut scalar_hints = Vec::new();
    let mut reductions = Vec::new();
    let mut sums = vec![[0u64; EXTENSION]; rows.len()];
    let mut row_seals = vec![[0u8; 32]; rows.len()];
    let mut seal = [0u8; 32];
    for group in 0..groups {
        let mut packet = Vec::from(seal);
        let mut coeffs = [[0u32; EXTENSION]; 4];
        for (j, limbs) in coeffs.iter_mut().enumerate() {
            let w = weights
                .get(4 * group + j)
                .copied()
                .unwrap_or(Challenge::ZERO);
            let scaled = w * scale;
            let basis: &[BabyBear] = scaled.as_basis_coefficients_slice();
            let mut hint = Vec::new();
            for (limb, &value) in limbs.iter_mut().zip(basis) {
                *limb = value.as_canonical_u32();
                packet.extend_from_slice(&limb.to_le_bytes());
                hint.extend(digits((*limb).into(), 8));
            }
            weight_hints.push(hint);
        }
        seal = keccak(&packet);
        for ((row, sum), row_seal) in rows.iter().zip(&mut sums).zip(&mut row_seals) {
            let mut packet = Vec::from(*row_seal);
            for (j, limbs) in coeffs.iter().enumerate() {
                let a = row.get(4 * group + j).copied().unwrap_or(BabyBear::ZERO);
                let a = if auth.is_some() {
                    a.to_unique_u32()
                } else {
                    a.as_canonical_u32()
                };
                packet.extend_from_slice(&a.to_le_bytes());
                scalar_hints.push(digits(a.into(), 8).collect());
                for (s, &b) in sum.iter_mut().zip(limbs) {
                    *s += u64::from(a) * u64::from(b);
                }
            }
            *row_seal = keccak(&packet);
            for s in sum {
                reductions.push(digits(*s / P, 9).chain(digits(*s % P, 8)).collect());
                *s %= P;
            }
        }
    }
    let mut values = Vec::with_capacity(rows.len());
    let mut salts = Vec::new();
    let mut paths = Vec::new();
    let mut bits = Vec::new();
    for (i, ((row, sum), row_seal)) in rows.iter().zip(sums).zip(row_seals).enumerate() {
        if let Some(a) = &auth {
            let index = a.indices[i];
            let (bytes, siblings) = a.audit.opening(a.root, index, a.depth)?;
            let (words, salt) = bytes
                .split_at_checked(4 * row.len())
                .context("short salted row")?;
            ensure!(
                salt.len() == 4 * SALT_FIELDS
                    && words
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .zip(*row)
                        .all(|(w, v)| u32::from_le_bytes(*w) == v.to_unique_u32()),
                "committed row differs from arithmetic input"
            );
            salts.push(cells(salt));
            paths.extend(siblings.iter().map(|s| cells(s)));
            bits.push(
                (0..a.depth)
                    .map(|k| E::new(((index >> k) & 1) as u64, 0))
                    .collect(),
            );
            seal = keccak(&[seal.as_slice(), &a.root, &(index as u128).to_le_bytes()].concat());
        }
        let expected: Challenge = row.iter().zip(weights).map(|(&a, &w)| w * a).sum();
        values.push(expected);
        let expected: &[BabyBear] = expected.as_basis_coefficients_slice();
        let mut packet = [seal, row_seal].concat();
        for (s, limb) in sum.into_iter().zip(expected) {
            ensure!(
                u64::from(limb.as_canonical_u32()) == s,
                "native row dot mismatch"
            );
            packet.extend_from_slice(&u128::from(GEN.pow(s).c0).to_le_bytes());
        }
        seal = keccak(&packet);
    }
    let mut geometry = format!("GROUPS = {groups}\nROWS = {}", rows.len());
    let mut inputs = vec![
        ("weight".into(), weight_hints),
        ("scalar".into(), scalar_hints),
        ("reduction".into(), reductions),
    ];
    let mut mutations = vec![("weight", 0, 8), ("scalar", 0, 0), ("reduction", 0, 0)];
    use std::fmt::Write;
    write!(
        geometry,
        "\nAUTHENTICATE = {}\nDEPTH = {}\nROW_TAG = {}\nNODE_TAG = {}\nSALT_WORDS = {}\nROW_BYTES = {}",
        usize::from(auth.is_some()),
        auth.as_ref().map_or(1, |a| a.depth),
        u128::from_le_bytes(*ROW_TAG),
        u128::from_le_bytes(*NODE_TAG),
        (4 * SALT_FIELDS).div_ceil(16),
        16 + 4 * (groups * 4 + SALT_FIELDS)
    )?;
    if let Some(a) = auth {
        inputs.extend([
            ("salt".into(), salts),
            ("trace_root".into(), vec![cells(&a.root)]),
            ("path".into(), paths),
            ("query_index".into(), bits),
        ]);
        mutations.extend([
            ("salt", 0, 0),
            ("trace_root", 0, 0),
            ("path", 0, 0),
            ("query_index", 0, 0),
        ]);
    }
    let body = concat!(
        include_str!("authenticated_dot.py"),
        "\n",
        include_str!("batch_dot.py")
    );
    let source = program(&geometry, body)?;
    let metrics = guest::measure(&source, &inputs, seal, &mutations, [GEN, E::new(1, 0)])?;
    Ok((metrics, values))
}
