//! Public artifacts for the independently verifiable BabyBear record client.
use anyhow::{Result, ensure};
use p3_air::BaseAir;
use p3_uni_stark::{Proof, prove, verify};
use recursive_imt_prover::{
    binary::{AggregatePublic, ClientWitness, IMT_DEPTH, MAX_CHILDREN, cli::fixtures},
    files::{read_bounded, read_json, write_json},
};
use std::{fs, io::Read, path::Path, sync::Arc, time::Instant};

use super::{
    Config, MembershipAir, Options, commitments, record, row_dot, setup,
    trace_openings::VerifierHashes,
};

pub fn run(dir: &Path, generate: Option<u8>, blowup: usize, options: &Options) -> Result<()> {
    ensure!(
        !options.prove_trace_openings,
        "select --prove-commitments for saved records"
    );
    let air = MembershipAir::record();
    let (config, security) = setup(&air, blowup, None)?;
    let started = Instant::now();
    if generate.is_some() || options.witness_file.is_some() {
        ensure!(
            !dir.exists(),
            "client proof output directory already exists"
        );
        let parent = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let pending = tempfile::tempdir_in(parent)?;
        let users = if let Some(file) = &options.witness_file {
            const LIMIT: usize = 64 * 1024;
            let bytes = if file == Path::new("-") {
                let mut bytes = Vec::new();
                std::io::stdin()
                    .lock()
                    .take((LIMIT + 1) as u64)
                    .read_to_end(&mut bytes)?;
                ensure!(
                    bytes.len() <= LIMIT,
                    "private record witness exceeds the input limit"
                );
                bytes
            } else {
                read_bounded(file, LIMIT)?
            };
            let witness = serde_json::from_slice::<ClientWitness>(&bytes).map_err(|err| {
                anyhow::anyhow!(
                    "invalid private witness JSON at line {}, column {}",
                    err.line(),
                    err.column()
                )
            })?;
            vec![(None, witness)]
        } else {
            fixtures(IMT_DEPTH, usize::from(generate.expect("fixture count")))?
                .into_iter()
                .map(|(expected, witness)| (Some(expected), witness))
                .collect()
        };
        let n = users.len();
        let mut children = Vec::with_capacity(users.len());
        for (i, (expected, witness)) in users.into_iter().enumerate() {
            let start = Instant::now();
            let (trace, public) = record::trace(&witness)?;
            ensure!(
                expected.as_ref().is_none_or(|claim| claim == &public),
                "record {i} disagrees with the independently computed public statement"
            );
            let proof = prove(&config, &air, trace, &record::public_values(&public))?;
            ensure!(
                proof.proven_security(&security).security_bits() >= 128,
                "field protocol bound below target"
            );
            let wire = postcard::to_allocvec(&proof)?;
            verify(&config, &air, &proof, &record::public_values(&public))?;
            fs::write(pending.path().join(format!("client-{i:02}.proof")), &wire)?;
            println!(
                "client={i} bytes={} prove={:.3?}",
                wire.len(),
                start.elapsed()
            );
            children.push(public);
        }
        write_json(
            &pending.path().join("statement.json"),
            &AggregatePublic { children },
        )?;
        fs::rename(pending.path(), dir)?;
        println!("record_clients={} generation={:.3?}", n, started.elapsed());
    }
    let list: AggregatePublic = read_json(&dir.join("statement.json"))?;
    ensure!(
        (1..=MAX_CHILDREN).contains(&list.children.len()),
        "unsupported client count"
    );
    if let Some(out) = &options.prepare_leanvm {
        fs::create_dir(out)?;
    }
    let started = Instant::now();
    for (i, public) in list.children.iter().enumerate() {
        let bytes = read_bounded(&dir.join(format!("client-{i:02}.proof")), 1 << 23)?;
        let (proof, rest): (Proof<Config>, _) = postcard::take_from_bytes(&bytes)?;
        ensure!(
            rest.is_empty() && proof.degree_bits == air.degree_bits(),
            "invalid record proof encoding or degree"
        );
        let values = record::public_values(public);
        verify(&config, &air, &proof, &values)?;
        if options.prepare_leanvm.is_some() || options.prove_commitments || options.prove_row_dot {
            let audit = Arc::new(VerifierHashes::default());
            let (logging, _) = setup(&air, blowup, Some(audit.clone()))?;
            verify(&logging, &air, &proof, &values)?;
            if let Some(batch) = &options.prepare_leanvm {
                let out = batch.join(format!("client-{i:02}"));
                fs::create_dir(&out)?;
                let mut cfg = options.clone();
                cfg.algebra_part = None;
                for bind in [true, false] {
                    cfg.bind_arithmetic = bind;
                    cfg.fri_rows_per_guest = (!bind).then_some(1);
                    commitments::prove(
                        &proof,
                        &audit,
                        &air,
                        security.fri_num_queries,
                        &[public.root, public.input_tag, public.output_commitment],
                        &cfg,
                        Some(&out),
                    )?;
                }
                println!("prepared_client={i}");
            } else if options.prove_commitments {
                commitments::prove(
                    &proof,
                    &audit,
                    &air,
                    security.fri_num_queries,
                    &[public.root, public.input_tag, public.output_commitment],
                    options,
                    None,
                )?;
            }
            if options.prove_row_dot {
                row_dot::prove(
                    &proof,
                    &audit,
                    air.width(),
                    options.row_dot_columns,
                    options.batch_row_dots,
                    options.row_dot_chunk_columns.map(usize::from),
                    options.authenticate_row_dots.then_some((
                        blowup + air.degree_bits(),
                        options.rows_per_guest.map(usize::from),
                    )),
                )?;
            }
        }
    }
    if let Some(out) = &options.prepare_leanvm {
        let statement =
            recursive_imt_prover::binary::aggregation_tree::TreeStatement::from_ordered_children(
                &list.children,
            )?;
        let mut bytes = Vec::from(statement.digest);
        bytes.push(statement.count);
        super::export::shared(&out.join("statement.digest"), &bytes)?;
        write_json(&out.join("statement.json"), &list)?;
    }
    println!(
        "verified_record_clients={} verify_wall={:.3?}",
        list.children.len(),
        started.elapsed()
    );
    Ok(())
}
