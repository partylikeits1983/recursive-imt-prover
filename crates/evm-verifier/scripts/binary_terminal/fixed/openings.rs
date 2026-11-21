//! Settlement-side producer and standalone native verifier for the two public
//! fixed-program evaluations of a strong BabyBear terminal proof.
use experimental_pcs::{
    ood::ood_sample,
    stack_open::{RingSwitchOpen, StackClaim, open_batch_mixed_whir_stacked},
    whir::commit,
    whir_config::WhirSecurityConfig,
};
use primitives::{
    field::{F64, F128},
    multilinear::mle_eval_par,
    transcript::ProverState,
};
use std::{
    error::Error,
    fs::File,
    io::{Read, Write},
    time::Instant,
};
use verifier::{
    Digest, E, Proof,
    imt_fixed::{self, Evaluation, LOG_WORDS, PROGRAM_CAP, RATE, VARIABLES},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn read_bounded(path: &str, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(format!("oversized file {path}").into());
    }
    Ok(bytes)
}

fn read_evaluations(path: &str) -> Result<[Evaluation; 2]> {
    const BYTES: usize = 2 * (LOG_WORDS + 1) * 16;
    let bytes = read_bounded(path, BYTES)?;
    if bytes.len() != BYTES {
        return Err("expected two 23-coordinate points and their values".into());
    }
    let mut scalars = bytes.as_chunks::<16>().0.iter().map(|encoded| {
        let [a, b] = encoded.as_chunks::<8>().0 else {
            unreachable!()
        };
        E::new(u64::from_le_bytes(*a), u64::from_le_bytes(*b))
    });
    Ok(std::array::from_fn(|_| Evaluation {
        point: std::array::from_fn(|_| scalars.next().unwrap()),
        value: scalars.next().unwrap(),
    }))
}

fn check(evaluations: &[Evaluation; 2], wire: &[u8]) -> Result<()> {
    let proof = Proof::from_bytes(wire).ok_or("invalid auxiliary proof encoding")?;
    let start = Instant::now();
    imt_fixed::verify(evaluations, &proof)?;
    println!(
        "fixed_native_verify_ms={:.3}",
        start.elapsed().as_secs_f64() * 1000.
    );
    Ok(())
}

fn prove(bytecode: &str, evaluations: &[Evaluation; 2], output: &str) -> Result<()> {
    let raw = read_bounded(bytecode, 8 << LOG_WORDS)?;
    if raw.len() != 8 << LOG_WORDS {
        return Err("unexpected program table size".into());
    }
    let table: Vec<_> = raw
        .as_chunks::<8>()
        .0
        .iter()
        .map(|bytes| F64(u64::from_le_bytes(*bytes)))
        .collect();
    drop(raw);
    let mut claims = Vec::new();
    for evaluation in evaluations {
        let point: Vec<_> = evaluation
            .padded_point()
            .iter()
            .map(|x| F128::from_limbs([x.c0, x.c1]))
            .collect();
        let value = F128::from_limbs([evaluation.value.c0, evaluation.value.c1]);
        if mle_eval_par(&table, &point) != value {
            return Err("incorrect fixed bytecode evaluation".into());
        }
        claims.push(StackClaim::Point {
            offset: 0,
            low_point: point,
            value,
        });
    }
    let config = WhirSecurityConfig::compact_terminal()?;
    let started = Instant::now();
    let (cap, precomputed) = commit(&table, VARIABLES, config.initial_k, RATE);
    if Digest(cap.root) != PROGRAM_CAP {
        return Err("table commitment differs from the pinned BabyBear program".into());
    }
    println!("fixed_precompute_s={:.3}", started.elapsed().as_secs_f64());
    let started = Instant::now();
    let (iv, statement) = imt_fixed::seed(evaluations);
    let mut transcript = ProverState::new_hash_chain(iv.words(), statement.words());
    transcript.add_root(&cap.root);
    claims.push(ood_sample(&mut transcript, &table, VARIABLES));
    open_batch_mixed_whir_stacked(
        &mut transcript,
        VARIABLES,
        table,
        precomputed,
        &config,
        &claims,
        &RingSwitchOpen {
            offset: 0,
            claims: vec![],
        },
    );
    let wire = transcript.into_proof().to_bytes();
    println!(
        "fixed_prove_s={:.3} fixed_proof_bytes={}",
        started.elapsed().as_secs_f64(),
        wire.len()
    );
    check(evaluations, &wire)?;
    File::create_new(output)?.write_all(&wire)?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, bytecode, evaluations, output] if cmd == "prove" => {
            let threads = std::env::var("IMT_THREADS")
                .unwrap_or_else(|_| "2".into())
                .parse()?;
            if threads == 0 {
                return Err("IMT_THREADS must be positive".into());
            }
            parallel::set_num_threads(threads);
            prove(bytecode, &read_evaluations(evaluations)?, output)
        }
        [cmd, evaluations, proof] if cmd == "verify" => check(
            &read_evaluations(evaluations)?,
            &read_bounded(proof, 1 << 20)?,
        ),
        _ => Err(
            "expected prove BYTECODE CHECKED_CLAIMS NEW_PROOF or verify CHECKED_CLAIMS PROOF"
                .into(),
        ),
    }
}
