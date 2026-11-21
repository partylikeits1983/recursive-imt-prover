//! One real opening-batching dot product, with all eight BabyBear extension coordinates.
//! The host supplies the authenticated row and challenge powers. The public digest binds
//! their canonical encodings and the canonical result. Power derivation is outside this guest.
use anyhow::{Result, ensure};
use p3_baby_bear::BabyBear;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use p3_uni_stark::Proof;
use recursive_imt_prover::binary::tree::{Hash, keccak};
use std::fmt::Write;
use verifier::E;

use super::{Challenge, Config, EXTENSION, TRACE_BATCH, trace_openings::VerifierHashes};

pub const GEN: E = E::new(2, 0);
pub const P: u64 = BabyBear::ORDER_U32 as u64;

pub fn digits(value: u64, count: usize) -> impl Iterator<Item = E> {
    (0..count).map(move |k| GEN.pow((value >> (4 * k)) & 15))
}

fn tables() -> Result<String> {
    let mut code = String::new();
    for (base, width, scale) in [(0, 8, 1u128), (128, 9, u128::from(P))] {
        for k in 0..width {
            for d in 0..16 {
                let exp = ((d as u128) << (4 * k)) * scale % u128::from(u64::MAX);
                writeln!(
                    code,
                    "    tabs[GEN ** {}] = {}",
                    base + 16 * k + d,
                    GEN.pow(exp as u64).c0
                )?;
            }
        }
    }
    for d in 0..16 {
        writeln!(code, "    tabs[GEN ** {}] = {d}", 272 + d)?;
    }
    Ok(code)
}

pub fn program(geometry: &str, body: &str) -> Result<String> {
    Ok(format!(
        "{geometry}\n{}\n{}",
        include_str!("row_arithmetic.py"),
        body.replace("TABLE_INITIALIZERS", tables()?.trim_end())
    ))
}

pub fn prove(
    proof: &Proof<Config>,
    audit: &VerifierHashes,
    width: usize,
    prefix: Option<usize>,
    batched: bool,
    chunk: Option<usize>,
    authentication: Option<(usize, Option<usize>)>,
) -> Result<()> {
    let fri = &proof.opening_proof.1;
    let samples = audit.samples.lock().unwrap();
    // The native verifier draws the AIR challenge and zeta, then the PCS batching
    // challenge, followed by one folding challenge per FRI commitment.
    ensure!(
        samples.len() == (3 + fri.commit_phase_commits.len()) * EXTENSION,
        "unexpected challenge schedule, {} samples",
        samples.len()
    );
    let alpha =
        Challenge::from_basis_coefficients_slice(&samples[2 * EXTENSION..3 * EXTENSION]).unwrap();
    drop(samples);
    let row = &fri.input_openings[TRACE_BATCH].opened_values[0][0];
    ensure!(
        row.len() == width + EXTENSION,
        "unexpected main trace width"
    );
    let columns = prefix.unwrap_or(row.len());
    ensure!(
        (1..=row.len()).contains(&columns),
        "row prefix must contain 1 to {} columns",
        row.len()
    );
    let row = &row[..columns];
    // At the same height the randomization matrix precedes the trace's first opening point.
    let offset = fri.input_openings[0].opened_values[0][0].len();
    ensure!(offset == 2 * EXTENSION, "unexpected batching offset");
    let groups = row.len().div_ceil(4);
    let weights = alpha
        .powers()
        .skip(offset)
        .take(row.len())
        .collect::<Vec<_>>();
    if let Some((depth, rows_per_guest)) = authentication {
        return super::batch_dot::prove_authenticated(
            &fri.input_openings[TRACE_BATCH].opened_values,
            &weights,
            super::batch_dot::Authentication {
                audit,
                root: proof.commitments.trace.roots()[0],
                depth,
                indices: &audit.indices.lock().unwrap(),
            },
            rows_per_guest,
        );
    }
    if batched {
        return super::batch_dot::prove(
            &fri.input_openings[TRACE_BATCH].opened_values,
            &weights,
            chunk.unwrap_or(weights.len()),
        );
    }
    let expected: Challenge = row.iter().zip(&weights).map(|(&a, &w)| w * a).sum();
    let mut sum = [0u64; EXTENSION];
    let mut columns = Vec::new();
    let mut reductions = Vec::new();
    let mut seal: Hash = [0; 32];
    for col in 0..groups * 4 {
        // Zero terms fill any partial final group and are bound into the public digest.
        let a = row
            .get(col)
            .copied()
            .unwrap_or(BabyBear::ZERO)
            .as_canonical_u32();
        let weight = weights.get(col).copied().unwrap_or(Challenge::ZERO);
        let mut hint: Vec<_> = digits(a.into(), 8).collect();
        let mut msg = Vec::from(seal);
        msg.extend_from_slice(&u128::from(a).to_le_bytes());
        let coefficients: &[BabyBear] = weight.as_basis_coefficients_slice();
        for (s, &coeff) in sum.iter_mut().zip(coefficients) {
            let b = coeff.as_canonical_u32();
            msg.extend_from_slice(&b.to_le_bytes());
            *s += u64::from(a) * u64::from(b);
            hint.extend(digits(b.into(), 8));
        }
        columns.push(hint);
        seal = keccak(&msg);
        if col % 4 == 3 {
            for s in &mut sum {
                reductions.push(
                    digits(*s / P, 9)
                        .chain(digits(*s % P, 8))
                        .collect::<Vec<_>>(),
                );
                *s %= P;
            }
        }
    }
    let mut last = Vec::from(seal);
    let expected_limbs: &[BabyBear] = expected.as_basis_coefficients_slice();
    for (&limb, &s) in expected_limbs.iter().zip(&sum) {
        ensure!(
            u64::from(limb.as_canonical_u32()) == s,
            "native dot product mismatch"
        );
        last.extend_from_slice(&u128::from(GEN.pow(s).c0).to_le_bytes());
    }
    seal = keccak(&last);
    let source = program(&format!("GROUPS = {groups}"), include_str!("row_dot.py"))?;
    let inputs = vec![("column".into(), columns), ("reduction".into(), reductions)];
    let measured = super::guest::measure(
        &source,
        &inputs,
        seal,
        &[("column", 0, 8), ("reduction", 0, 0)],
        [GEN, E::new(1, 0)],
    )?;
    println!(
        "leanvm_trace_row_dot_columns={} extension_limbs={EXTENSION} {measured}",
        row.len()
    );
    Ok(())
}
