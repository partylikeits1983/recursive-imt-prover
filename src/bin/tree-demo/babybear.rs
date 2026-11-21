//! CLI for the depth-32 BabyBear record circuit and its binary recursive verifier.
use super::{Args, finish_run, scratch_directory};
use anyhow::{Context, Result, ensure};
use rayon::prelude::*;
use recursive_imt_prover::{
    binary::{AggregatePublic, MAX_CHILDREN, aggregation_tree::TreeStatement},
    files::{read_bounded, read_json, write_json},
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub(super) const PROTOCOL: &str = "imt-leanvm-babybear-record-v1";
#[derive(Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub(super) enum RoundTarget {
    #[value(name = "125")]
    Upstream,
    #[default]
    #[value(name = "128")]
    Strong,
}

impl RoundTarget {
    fn program(self) -> &'static str {
        match self {
            Self::Upstream => "a18e652224e5d4e2d33ffd09a096055c1aa18a46a55589ab1f2f4e8b812b66b3",
            Self::Strong => "5644f5b7e880f1a84f3c31ab4bee3c29261e1402421620714516deb545b5918c",
        }
    }

    fn bits(self) -> u32 {
        match self {
            Self::Upstream => 125,
            Self::Strong => 128,
        }
    }
}
const TRUSTED_KERNELS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/adapters/leanvm/recursion/babybear-record-v1.zip"
);

fn authority(profile: RoundTarget, compact: bool) -> Value {
    let mut result = json!({"protocol": PROTOCOL, "program": profile.program()});
    if profile == RoundTarget::Strong {
        result["leanvm_round_bits"] = json!(profile.bits());
    }
    if compact {
        result["transcript"] = json!("terminal-keccak-v1");
    }
    result
}

fn client_binary() -> Result<PathBuf> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let success = Command::new("cargo")
        .current_dir(repo)
        .args([
            "build",
            "--locked",
            "--release",
            "--quiet",
            "-p",
            "imt-leanvm-masked-client",
            "--example",
            "prime-fri-leaf",
            "--target-dir",
            "target",
        ])
        .status()?;
    ensure!(
        success.success(),
        "could not build the BabyBear record prover"
    );
    Ok(repo.join("target/release/examples/prime-fri-leaf"))
}

fn recursion_binary(kernels: &Path, profile: RoundTarget, threads: usize) -> Result<PathBuf> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = Command::new("python3")
        .arg(repo.join("adapters/leanvm/recursion/prepare.py"))
        .arg("--babybear")
        .arg(kernels)
        .arg("--round-bits")
        .arg(profile.bits().to_string())
        .arg("--cached")
        .arg(repo.join("target/leanvm-recursion-cli"))
        .stderr(Stdio::inherit())
        .output()?;
    ensure!(
        output.status.success(),
        "could not prepare the pinned BabyBear guest"
    );
    let binary = PathBuf::from(std::str::from_utf8(&output.stdout)?.trim());
    let id = Command::new(&binary)
        .env("IMT_THREADS", threads.to_string())
        .arg("program-id")
        .output()?;
    ensure!(
        id.status.success() && std::str::from_utf8(&id.stdout)?.trim() == profile.program(),
        "unexpected compiled BabyBear verifier program"
    );
    Ok(binary)
}

fn client_command(binary: &Path, threads: usize, directory: &Path) -> Command {
    let mut cmd = Command::new(binary);
    cmd.env("RAYON_NUM_THREADS", threads.to_string())
        .args(["--log-blowup", "5", "--client-dir"])
        .arg(directory);
    cmd
}

fn generate(bin: &Path, args: &Args, directory: &Path) -> Result<()> {
    if let Some(parent) = directory.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut command = client_command(bin, args.threads, directory);
    if let Some(witness) = &args.witness_file {
        ensure!(args.batch_size == 1, "one witness file proves one client");
        command.arg("--witness-file").arg(witness);
    } else {
        command
            .arg("--record-clients")
            .arg(args.batch_size.to_string());
    }
    let status = command.status()?;
    ensure!(status.success(), "BabyBear client generation failed");
    Ok(())
}

fn collect_clients(
    sources: &[PathBuf],
    directory: &Path,
    wrapped_profile: Option<RoundTarget>,
) -> Result<AggregatePublic> {
    fs::create_dir(directory)?;
    let mut children = Vec::with_capacity(sources.len());
    for (i, source) in sources.iter().enumerate() {
        let public: AggregatePublic = read_json(&source.join("statement.json"))?;
        let [record] = public
            .children
            .try_into()
            .map_err(|_| anyhow::anyhow!("expected one public record in {}", source.display()))?;
        if let Some(profile) = wrapped_profile {
            let trust: Value = read_json(&source.join("trusted.json"))?;
            ensure!(
                trust == authority(profile, false),
                "unexpected wrapped client verifier authority"
            );
            let expected = TreeStatement::from_ordered_children(std::slice::from_ref(&record))?;
            let proof = read_bounded(&source.join("root.imt"), 1 << 23)?;
            ensure!(
                proof.len() > 33 && proof.starts_with(&expected.bytes()),
                "wrapped client {i} differs from its public record"
            );
            fs::write(directory.join(format!("client-{i:02}.imt")), proof)?;
        } else {
            let proof = read_bounded(&source.join("client-00.proof"), 1 << 23)?;
            fs::write(directory.join(format!("client-{i:02}.proof")), proof)?;
        }
        children.push(record);
    }
    let public = AggregatePublic { children };
    write_json(&directory.join("statement.json"), &public)?;
    Ok(public)
}

// Both paths may be new. Resolve existing symlinks before comparing their
// components so a checkpoint cannot create the final output before publication.
fn prospective_path(path: &Path) -> Result<PathBuf> {
    let mut resolved = PathBuf::new();
    for part in std::path::absolute(path)?.components() {
        if part == std::path::Component::ParentDir {
            resolved.pop();
        } else {
            resolved.push(part);
            match resolved.symlink_metadata() {
                Ok(link) if link.is_symlink() => resolved = resolved.canonicalize()?,
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
    }
    Ok(resolved)
}

fn verify_file(
    binary: &Path,
    path: &Path,
    statement: &TreeStatement,
    threads: usize,
    compact: bool,
) -> Result<()> {
    ensure!(
        (34..=8 << 20).contains(&fs::metadata(path)?.len()),
        "invalid proof bundle length"
    );
    let result = Command::new(binary)
        .env("IMT_THREADS", threads.to_string())
        .arg(if compact { "verify-terminal" } else { "verify" })
        .arg(path)
        .arg(hex::encode(statement.digest))
        .arg(statement.count.to_string())
        .output()?;
    ensure!(
        result.status.success(),
        "LeanVM rejected the root: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    eprint!("{}", String::from_utf8_lossy(&result.stdout));
    Ok(())
}

fn verify_saved(args: &Args) -> Result<()> {
    let dir = args.out.as_deref().unwrap_or(Path::new("run/cyclic-tree"));
    let trust: Value = read_json(
        &args
            .trusted
            .clone()
            .unwrap_or_else(|| dir.join("trusted.json")),
    )?;
    let compact = trust.get("transcript").is_some();
    let profile = args.leanvm_round_bits.unwrap_or_default();
    ensure!(
        trust == authority(profile, compact) && (!args.compact_root || compact),
        "unexpected BabyBear verifier authority for the selected round target"
    );
    let statement = match &args.expected_statement {
        Some(s) => s.clone(),
        None => TreeStatement::from_ordered_children(
            &read_json::<AggregatePublic>(&dir.join("statement.json"))?.children,
        )?,
    };
    let binary = recursion_binary(Path::new(TRUSTED_KERNELS), profile, args.threads)?;
    let t = Instant::now();
    verify_file(
        &binary,
        &dir.join("root.imt"),
        &statement,
        args.threads,
        compact,
    )?;
    println!(
        "{}",
        json!({"verified":true,"protocol":PROTOCOL,"children":statement.count,"statement":hex::encode(statement.bytes()),"fresh_process_ms":t.elapsed().as_secs_f64()*1000.})
    );
    Ok(())
}

fn prepare_raw_clients(
    args: &Args,
    work: &Path,
    jobs: &Path,
) -> Result<(AggregatePublic, Duration)> {
    let client = client_binary()?;
    let generated = work.join("clients");
    let children = args.from_children.as_deref().unwrap_or(&generated);
    if !args.from_client.is_empty() {
        collect_clients(&args.from_client, children, None)?;
    } else if args.from_children.is_none() {
        generate(&client, args, children)?;
    }
    let public: AggregatePublic = read_json(&children.join("statement.json"))?;
    ensure!(
        public.children.len() == args.batch_size,
        "saved record count differs from --batch-size"
    );
    let export_started = Instant::now();
    let export = client_command(&client, args.threads, children)
        .args([
            "--verify-clients",
            "--algebra-page-size",
            "512",
            "--prepare-leanvm",
        ])
        .arg(jobs)
        .status()?;
    ensure!(
        export.success(),
        "could not verify the BabyBear proofs and export their public verifier advice"
    );
    Ok((public, export_started.elapsed()))
}

pub(super) fn run(args: &Args) -> Result<()> {
    if args.verify {
        return verify_saved(args);
    }
    let run_started = Instant::now();
    ensure!(
        (1..=MAX_CHILDREN).contains(&args.batch_size),
        "expected 1..={MAX_CHILDREN} records"
    );
    if let Some(directory) = &args.prepare_children {
        return generate(&client_binary()?, args, directory);
    }
    let destination = args.out.as_deref().filter(|_| args.keep);
    if let Some(path) = destination {
        ensure!(!path.exists(), "--keep requires a fresh directory");
        if let Some(nodes) = &args.checkpoint_dir {
            ensure!(
                !prospective_path(nodes)?.starts_with(prospective_path(path)?),
                "--checkpoint-dir must be outside the saved --out directory"
            );
        }
    }
    let parent = destination
        .map(|p| {
            p.parent()
                .filter(|v| !v.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
        })
        .unwrap_or(Path::new("run"));
    let scratch = scratch_directory(parent)?;
    let dir = scratch.path();
    let profile = args.leanvm_round_bits.unwrap_or_default();
    write_json(
        &dir.join("trusted.json"),
        &authority(profile, args.compact_root),
    )?;
    if args.setup_only {
        recursion_binary(Path::new(TRUSTED_KERNELS), profile, args.threads)?;
        println!(
            "{}",
            json!({"setup_only":true,"protocol":PROTOCOL,"program":profile.program(),"leanvm_round_bits":profile.bits()})
        );
        return finish_run(scratch, destination);
    }
    let work = tempfile::tempdir_in(dir)?;
    let jobs = work.path().join("jobs");
    let imported_wrappers = !args.from_wrapped_client.is_empty();
    let (public, export_time, kernels) = if imported_wrappers {
        let public = collect_clients(&args.from_wrapped_client, &jobs, Some(profile))?;
        let expected = TreeStatement::from_ordered_children(&public.children)?;
        fs::write(jobs.join("statement.digest"), expected.bytes())?;
        (public, Duration::ZERO, Path::new(TRUSTED_KERNELS))
    } else {
        let (public, elapsed) = prepare_raw_clients(args, work.path(), &jobs)?;
        (public, elapsed, jobs.as_path())
    };
    let n = args.batch_size;
    let expected = TreeStatement::from_ordered_children(&public.children)?;
    let binary = recursion_binary(kernels, profile, args.threads)?;
    let nodes = args
        .checkpoint_dir
        .clone()
        .unwrap_or_else(|| work.path().join("nodes"));
    let limits = args.proof_limits();
    let workers = limits.leaves.min(limits.aggregates.max(1));
    let t = Instant::now();
    if !imported_wrappers && workers > 1 {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()?;
        pool.install(|| {
            (0..n).into_par_iter().try_for_each(|index| -> Result<()> {
                let slot = rayon::current_thread_index().expect("inside the BabyBear worker pool");
                let threads = args.threads / workers + usize::from(slot < args.threads % workers);
                let status = Command::new(&binary)
                    .env("IMT_THREADS", threads.to_string())
                    .arg("bb-client")
                    .arg(&jobs)
                    .arg(&nodes)
                    .arg(index.to_string())
                    .status()?;
                ensure!(status.success(), "LeanVM could not wrap client {index}");
                Ok(())
            })
        })?;
    }
    let mut batch = Command::new(&binary);
    batch
        .env("IMT_THREADS", args.threads.to_string())
        .arg(if imported_wrappers {
            "bb-merge-wrapped"
        } else {
            "bb-batch"
        })
        .arg(&jobs)
        .arg(&nodes);
    if !args.compact_root {
        batch.arg("--recursive-only");
    }
    let result = batch.status()?;
    ensure!(result.success(), "BabyBear recursive aggregation failed");
    let proving_time = t.elapsed();
    let proof = if args.compact_root {
        "terminal.imt"
    } else {
        "root.imt"
    };
    fs::copy(nodes.join(proof), dir.join("root.imt"))?;
    write_json(&dir.join("statement.json"), &public)?;
    let t = Instant::now();
    verify_file(
        &binary,
        &dir.join("root.imt"),
        &expected,
        args.threads,
        args.compact_root,
    )?;
    let report = json!({
        "protocol": PROTOCOL, "program": profile.program(), "leanvm_round_bits": profile.bits(),
        "verified": true, "batch_size": n, "compact_root": args.compact_root,
        "statement": hex::encode(expected.bytes()), "proof_bytes": fs::metadata(dir.join("root.imt"))?.len() - 33,
        "imported_wrappers": imported_wrappers, "client_verify_and_export_s": export_time.as_secs_f64(),
        "wrap_and_aggregate_s": proving_time.as_secs_f64(),
        "fresh_process_verify_ms": t.elapsed().as_secs_f64() * 1000.,
        "wall_through_verification_s": run_started.elapsed().as_secs_f64(),
        "full_zk_established": false, "end_to_end_security_bits": Value::Null
    });
    write_json(&dir.join("report.json"), &report)?;
    work.close()
        .context("clean up intermediate verifier advice and nodes")?;
    finish_run(scratch, destination)?;
    println!("{report}");
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn nested_checkpoint_is_detected_through_existing_links() {
        let parent = tempfile::tempdir().unwrap();
        let real = parent.path().join("runs");
        fs::create_dir(&real).unwrap();
        let alias = parent.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let saved = prospective_path(&real.join("root")).unwrap();
        let nodes = prospective_path(&alias.join("root/nodes")).unwrap();
        let separate = prospective_path(&alias.join("root/../nodes")).unwrap();
        assert!(nodes.starts_with(&saved));
        assert!(!separate.starts_with(&saved));
        assert!(!saved.exists());
    }
}
