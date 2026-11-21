//! Cost of verifying a chain of canonical Mersenne31 products in binary leanVM.
use anyhow::{Context, Result, ensure};
use experimental_lean_vm_core::{
    ExperimentalProver,
    cpu::{execute, from_scalar},
};
use isa::{Program, Prover};
use std::{fmt::Write, time::Instant};
use verifier::{Digest, E, Proof};

const GEN: E = E::new(2, 0);
const P: u64 = (1 << 31) - 1;

fn digits(v: u64) -> impl Iterator<Item = E> {
    (0..8).map(move |i| GEN.pow((v >> (4 * i)) & 15))
}

fn main() -> Result<()> {
    let n: usize = std::env::args()
        .nth(1)
        .as_deref()
        .unwrap_or("256")
        .parse()?;
    ensure!((1..=16384).contains(&n), "expected 1 to 16384 products");
    let (mut a, mut b) = (7_u64, 19_u64);
    let mut rows = Vec::new();
    for _ in 0..n {
        let product = a * b;
        let c = product % P;
        rows.push(
            digits(b)
                .chain(digits(product / P))
                .chain(digits(c))
                .collect::<Vec<_>>(),
        );
        (a, b) = (b, c);
    }
    let native = vec![("digits".to_owned(), rows)];
    let witness = vec![(
        "digits".to_owned(),
        native[0]
            .1
            .iter()
            .map(|row| row.iter().copied().map(from_scalar).collect())
            .collect::<Vec<_>>(),
    )];
    let input = [GEN.pow(a), GEN.pow(b)];
    let mut table = String::new();
    for (bank, scale) in [(0, 1_u64), (128, P)] {
        for j in 0..8 {
            for digit in 0..16_u64 {
                let index = bank + 16 * j + digit;
                let entry = GEN.pow((digit << (4 * j)) * scale);
                writeln!(table, "    tables[GEN ** {index}] = {}", entry.c0)?;
            }
        }
    }
    let source = format!(
        "N = {n}\n{}",
        include_str!("m31-product.py").replace("TABLE_INITIALIZERS", &table)
    );
    let ast = zkdsl_compiler::parse(&source).map_err(anyhow::Error::msg)?;
    let program: Program = zkdsl_compiler::compile(&ast).into();
    let run = execute(&program, &witness, input.map(from_scalar))?;
    ensure!(
        run.unconstrained_reads.is_empty(),
        "guest used an unassigned cell"
    );
    let mut bad = witness.clone();
    bad[0].1[n / 2][8] = from_scalar(GEN.pow(16));
    ensure!(
        execute(&program, &bad, input.map(from_scalar)).is_err(),
        "invalid quotient digit accepted"
    );
    let mut wrong = witness.clone();
    let qdigit = wrong[0].1[n / 2][8];
    wrong[0].1[n / 2][8] = if qdigit == from_scalar(E::new(1, 0)) {
        from_scalar(GEN)
    } else {
        from_scalar(E::new(1, 0))
    };
    ensure!(
        execute(&program, &wrong, input.map(from_scalar)).is_err(),
        "substituted quotient accepted"
    );
    let t = Instant::now();
    let (proof, _) =
        ExperimentalProver::prove(&program, &native, input, 2).map_err(anyhow::Error::msg)?;
    let prove_s = t.elapsed().as_secs_f64();
    let public = Digest::from_halves(input[0], input[1]);
    let wire = proof.to_bytes();
    let decoded = Proof::from_bytes(&wire).context("decoding execution proof")?;
    verifier::verify_execution(program.bytecode(), &public.0, &decoded)?;
    println!(
        "products={n} instructions={} cells={} proof_bytes={} prove_s={prove_s:.3}",
        run.cycles,
        run.mem_used,
        wire.len()
    );
    Ok(())
}
