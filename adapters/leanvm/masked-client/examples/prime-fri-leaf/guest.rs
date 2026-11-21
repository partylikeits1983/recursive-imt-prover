use std::{
    fmt,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use experimental_lean_vm_core::{
    ExperimentalProver,
    cpu::{execute, from_scalar},
};
use isa::{Program, Prover};
use recursive_imt_prover::binary::tree::Hash;
use verifier::E;

use super::trace_openings::cells;

pub struct Measurement {
    pub cycles: usize,
    permutations: usize,
    pub elapsed: Duration,
    bytes: usize,
}

impl fmt::Display for Measurement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "instructions={} keccak_permutations={} prove={:.3?} execution_proof_bytes={}",
            self.cycles, self.permutations, self.elapsed, self.bytes
        )
    }
}

pub fn measure(
    source: &str,
    inputs: &[(String, Vec<Vec<E>>)],
    seal: Hash,
    mutations: &[(&str, usize, usize)],
    alternatives: [E; 2],
) -> Result<Measurement> {
    let ast = zkdsl_compiler::parse(source).map_err(anyhow::Error::msg)?;
    let program: Program = zkdsl_compiler::compile(&ast).into();
    let public: [E; 2] = cells(&seal).try_into().unwrap();
    let mut witness: Vec<_> = inputs
        .iter()
        .map(|(tag, rows)| {
            (
                tag.clone(),
                rows.iter()
                    .map(|r| r.iter().copied().map(from_scalar).collect::<Vec<_>>())
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    let execution = execute(&program, &witness, public.map(from_scalar))?;
    ensure!(
        execution.unconstrained_reads.is_empty(),
        "guest used unassigned memory at {:?}",
        execution
            .unconstrained_reads
            .iter()
            .take(8)
            .collect::<Vec<_>>()
    );
    let cycles = execution.cycles;
    drop(execution);
    let [first, second] = alternatives.map(from_scalar);
    for &(tag, row, col) in mutations {
        let stream = witness
            .iter()
            .position(|(name, _)| name == tag)
            .context("unknown hint stream")?;
        let old = witness[stream].1[row][col];
        witness[stream].1[row][col] = if old == first { second } else { first };
        ensure!(
            execute(&program, &witness, public.map(from_scalar)).is_err(),
            "accepted changed {tag} hint at [{row}][{col}]"
        );
        witness[stream].1[row][col] = old;
    }
    drop(witness);
    let start = Instant::now();
    let (outer, stats) =
        ExperimentalProver::prove(&program, inputs, public, 2).map_err(anyhow::Error::msg)?;
    let elapsed = start.elapsed();
    let wire = outer.to_bytes();
    let decoded = verifier::Proof::from_bytes(&wire).context("invalid guest execution proof")?;
    verifier::verify_execution(program.bytecode(), &seal, &decoded)?;
    let mut changed = seal;
    changed[0] ^= 1;
    ensure!(
        verifier::verify_execution(program.bytecode(), &changed, &decoded).is_err(),
        "accepted wrong guest statement"
    );
    Ok(Measurement {
        cycles,
        permutations: stats.table_heights[5],
        elapsed,
        bytes: wire.len(),
    })
}
