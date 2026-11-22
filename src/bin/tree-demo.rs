#[path = "tree-demo/babybear.rs"]
mod babybear;
#[path = "tree-demo/leanvm.rs"]
mod leanvm;
#[path = "tree-demo/progress.rs"]
mod progress;
#[path = "tree-demo/resources.rs"]
mod resources;
#[path = "tree-demo/schedule.rs"]
mod schedule;
#[path = "tree-demo/storage.rs"]
mod storage;

use std::{
    fs,
    io::{self, IsTerminal},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    thread::available_parallelism,
    time::Instant,
};

use anyhow::{Result, ensure};
use clap::{CommandFactory, FromArgMatches, Parser, ValueEnum, parser::ValueSource};
use imt_flock_backend::{
    HashBackend, MAX_VERIFIER_BYTES, WHIR_FOLD, WHIR_LOG_INV_RATE, compact_aggregate_proof,
    verifier_key_digest,
};
use mimalloc::MiMalloc;
use rayon::{ThreadPoolBuilder, prelude::*};
use serde::Serialize;
use serde_json::{Value, json};

use recursive_imt_prover::{
    benchmark::{environment, ms, statistics},
    binary::{
        IMT_DEPTH, MAX_CHILDREN,
        aggregation_tree::{
            RootVerifier, STATEMENT_BYTES, TreeProof, TreeStatement,
            cyclic::{CyclicVerifier, PROTOCOL, PreparedCyclicMerge, TrustedVerifier},
        },
        cli::membership_fixtures,
        engine::Settings,
        relation::{AggregatePublic, ClientPublic, ClientWitness},
        veil::{
            aggregate::{
                AggregationMetrics, MaskedChildInput, PreparedMaskedAggregate, StatementFormat,
            },
            child::{self, MaskedMembershipProof, PreparedMembership},
            parameters::Parameters,
        },
    },
    files::{read_bounded, read_json, write_json},
};

use progress::{TreeKind, TreeProgress};
use resources::{ProcessMonitor, print_machine};
use schedule::{Input, Limits};
use storage::{StoredProof, scratch_directory};

#[global_allocator]
static ALLOCATOR: MiMalloc = MiMalloc;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Backend {
    Leanvm,
    LeanvmMasked,
    /// Experimental hiding BabyBear record proofs wrapped in non-hiding binary LeanVM.
    LeanvmBabybear,
    Masked,
}

#[derive(Parser)]
#[command(group(clap::ArgGroup::new("client_source").args(["from_children", "from_client", "from_wrapped_client"])))]
#[command(
    name = "cargo prove",
    bin_name = "cargo prove",
    about = "Watch synthetic Keccak IMT client proofs aggregate into a verified root. The default LeanVM client is non-hiding.",
    after_help = "Examples:\n  cargo prove -j 3                     Prove a 64-child tree, up to three proofs at once across levels\n  cargo prove -n 8 -j 3                Prove a smaller eight-child tree\n  cargo prove -j 3 --parallel-nodes 1  Allow one aggregate within the three-proof budget"
)]
struct Args {
    /// Prover backend. The default synthetic demo uses non-hiding LeanVM recursion.
    #[arg(long, value_enum)]
    backend: Option<Backend>,
    /// LeanVM per-round target for the BabyBear record backend (default 128).
    #[arg(long, value_enum)]
    leanvm_round_bits: Option<babybear::RoundTarget>,
    /// Produce the smaller Keccak-transcript terminal proof at the final LeanVM merge.
    #[arg(long, conflicts_with_all = ["prepare_children", "setup_only"])]
    compact_root: bool,
    /// Number of client proofs. LeanVM accepts 1..=64. The custom tree accepts powers of two in 4..=64.
    #[arg(short = 'n', long, default_value_t = MAX_CHILDREN)]
    batch_size: usize,
    /// Total prover threads. LeanVM uses up to 5 by default; masked uses available CPUs.
    #[arg(long, hide_default_value = true, default_value_t = available_parallelism().map_or(1, usize::from).min(64))]
    threads: usize,
    /// Maximum simultaneous proofs across all levels. Defaults to 1 for LeanVM and 2 for masked.
    #[arg(short = 'j', long, default_value = "2", hide_default_value = true)]
    jobs: NonZeroUsize,
    /// Limit child proofs within the shared --jobs budget.
    #[arg(long)]
    parallel_children: Option<NonZeroUsize>,
    /// Limit aggregate proofs across all levels within the shared --jobs budget.
    #[arg(long)]
    parallel_nodes: Option<NonZeroUsize>,
    /// Directory for --keep or --verify. Temporary demos use an isolated directory under run/.
    #[arg(short, long)]
    out: Option<PathBuf>,
    /// Save the verified root, public statements, verifier metadata and report in a fresh directory.
    #[arg(long, requires = "out", conflicts_with = "verify")]
    keep: bool,
    /// Also print the machine-readable summary when stdout is a terminal.
    #[arg(long)]
    json: bool,
    /// Verify a saved proof from --out.
    #[arg(long)]
    verify: bool,
    /// Independently expected 33-byte ordered digest and count, in hex. Replaces statement.json.
    #[arg(long, requires_all = ["verify", "trusted"], value_parser = parse_expected_statement)]
    expected_statement: Option<TreeStatement>,
    /// Independently trusted protocol, verifier identity and key digest for a saved proof.
    #[arg(long, requires = "verify")]
    trusted: Option<PathBuf>,
    /// Prepare the circuits and exit before generating proofs.
    #[arg(long, conflicts_with = "verify")]
    setup_only: bool,
    /// Generate and verify child proofs in a fresh directory for later replay.
    #[arg(long, conflicts_with_all = ["from_children", "verify", "setup_only", "out", "keep"])]
    prepare_children: Option<PathBuf>,
    /// Prove a single private BabyBear record witness locally. Use '-' to read JSON from stdin.
    #[arg(long, requires = "prepare_children")]
    witness_file: Option<PathBuf>,
    /// Aggregate a prepared directory of child proofs without proving any children.
    #[arg(long, conflicts_with_all = ["verify", "setup_only"])]
    from_children: Option<PathBuf>,
    /// Append one client's public BabyBear proof directory, in settlement order. Repeat per client.
    #[arg(long, conflicts_with_all = ["verify", "setup_only", "prepare_children"])]
    from_client: Vec<PathBuf>,
    /// Append one complete regular LeanVM-wrapped BabyBear client in settlement order.
    #[arg(long, conflicts_with_all = ["verify", "setup_only", "prepare_children"])]
    from_wrapped_client: Vec<PathBuf>,
    /// Keep verified BabyBear wrapping nodes here to resume an interrupted aggregation.
    #[arg(long, requires = "client_source")]
    checkpoint_dir: Option<PathBuf>,
    /// Use the masked leaf circuit with 64-bit packed path and padding checks.
    #[arg(long, conflicts_with = "verify")]
    packed_lanes: bool,
    /// Select the experimental masked preimage client in place of the default LeanVM demo.
    #[arg(long, conflicts_with_all = ["packed_lanes", "verify"])]
    preimage: bool,
}

impl Args {
    fn child_protocol(&self) -> &'static str {
        if self.backend == Some(Backend::LeanvmMasked) {
            child::ALIGNED_PREIMAGE_PROTOCOL
        } else if self.preimage {
            child::PREIMAGE_PROTOCOL
        } else if self.packed_lanes {
            child::PACKED_PROTOCOL
        } else {
            child::PROTOCOL
        }
    }

    fn proof_limits(&self) -> Limits {
        let jobs = self.jobs.get().min(self.threads);
        let limit = |setting: Option<NonZeroUsize>, width: usize| {
            setting.map_or(jobs, NonZeroUsize::get).min(jobs).min(width)
        };
        Limits {
            jobs,
            leaves: limit(self.parallel_children, self.batch_size),
            aggregates: limit(self.parallel_nodes, self.batch_size - 1),
        }
    }
}

#[derive(Serialize)]
struct ChildMetrics {
    witness_ms: f64,
    prove_ms: f64,
    decode_verify_ms: f64,
    proof_bytes: usize,
}

enum Proof {
    Leaf(StoredProof<ClientPublic>, Option<ChildMetrics>),
    Aggregate(StoredProof<AggregatePublic>, AggregationMetrics),
}

enum Leaf {
    Generate(ClientPublic, ClientWitness),
    Saved(StoredProof<ClientPublic>),
}

struct NodeMetrics {
    index: usize,
    started: Instant,
    finished: Instant,
    proof_ms: f64,
    report: Value,
}

fn level_wall_ms(nodes: &[NodeMetrics]) -> f64 {
    let started = nodes.iter().map(|node| node.started).min().unwrap();
    let finished = nodes.iter().map(|node| node.finished).max().unwrap();
    finished.duration_since(started).as_secs_f64() * 1000.0
}

fn node_reports(nodes: &[NodeMetrics]) -> Vec<&Value> {
    nodes.iter().map(|node| &node.report).collect()
}

fn main() -> Result<()> {
    let matches = Args::command().get_matches();
    let mut args = Args::from_arg_matches(&matches)?;
    let masked_inputs = args.preimage
        || args.packed_lanes
        || args.from_children.is_some()
        || args.prepare_children.is_some();
    let individual_count = args.from_client.len() + args.from_wrapped_client.len();
    let backend = match args.backend {
        Some(backend) => backend,
        None if args.verify => {
            let dir = args.out.as_deref().unwrap_or(Path::new("run/cyclic-tree"));
            let trust: Value = read_json(
                args.trusted
                    .clone()
                    .unwrap_or_else(|| dir.join("trusted.json"))
                    .as_path(),
            )?;
            if trust["protocol"].as_str() == Some(babybear::PROTOCOL) {
                Backend::LeanvmBabybear
            } else if matches!(
                trust["protocol"].as_str(),
                Some(leanvm::MASKED_PROTOCOL | leanvm::MASKED_VARIABLE_PROTOCOL)
            ) {
                Backend::LeanvmMasked
            } else if matches!(
                trust["protocol"].as_str(),
                Some(leanvm::PROTOCOL | leanvm::VARIABLE_PROTOCOL)
            ) {
                Backend::Leanvm
            } else {
                Backend::Masked
            }
        }
        None if args.witness_file.is_some()
            || individual_count != 0
            || args.leanvm_round_bits.is_some() =>
        {
            Backend::LeanvmBabybear
        }
        None if masked_inputs || args.setup_only => Backend::Masked,
        None => Backend::Leanvm,
    };
    let vm = matches!(
        backend,
        Backend::Leanvm | Backend::LeanvmMasked | Backend::LeanvmBabybear
    );
    let private_vm = backend == Backend::LeanvmMasked;
    ensure!(
        args.leanvm_round_bits.is_none() || backend == Backend::LeanvmBabybear,
        "--leanvm-round-bits requires the BabyBear record backend"
    );
    ensure!(
        backend == Backend::LeanvmBabybear
            || (args.witness_file.is_none() && individual_count == 0),
        "individual record inputs require --backend leanvm-babybear"
    );
    if matches.value_source("batch_size") == Some(ValueSource::DefaultValue) {
        if args.witness_file.is_some() {
            args.batch_size = 1;
        } else if individual_count != 0 {
            args.batch_size = individual_count;
        }
    }
    ensure!(
        individual_count == 0 || individual_count == args.batch_size,
        "--batch-size differs from the number of client directories"
    );
    ensure!(
        args.checkpoint_dir.is_none() || backend == Backend::LeanvmBabybear,
        "--checkpoint-dir requires --backend leanvm-babybear"
    );
    ensure!(
        !args.compact_root || (vm && (args.verify || args.batch_size >= 2)),
        "the compact profile requires a LeanVM merge of at least two proofs"
    );
    if vm {
        ensure!(
            if backend == Backend::LeanvmBabybear {
                !args.packed_lanes && !args.preimage
            } else if private_vm {
                !args.packed_lanes
            } else {
                !masked_inputs
            },
            "these client options are incompatible with the selected LeanVM backend"
        );
        if matches.value_source("threads") == Some(ValueSource::DefaultValue) {
            args.threads = available_parallelism().map_or(1, usize::from).min(5);
        }
        if matches.value_source("jobs") == Some(ValueSource::DefaultValue) {
            args.jobs = NonZeroUsize::MIN;
        }
    }
    ensure!(
        (1..=64).contains(&args.threads),
        "threads must be in 1..=64"
    );
    ThreadPoolBuilder::new()
        .num_threads(args.threads)
        .build_global()?;
    if backend == Backend::LeanvmBabybear {
        return babybear::run(&args);
    }
    if vm && args.verify {
        return leanvm::verify_saved(&args, private_vm);
    } else if args.verify {
        return verify_files(
            args.out.as_deref().unwrap_or(Path::new("run/cyclic-tree")),
            args.trusted.as_deref(),
            args.expected_statement.as_ref(),
            ProcessMonitor::start(|_| {}),
        );
    }
    ensure!(
        (1..=MAX_CHILDREN).contains(&args.batch_size),
        "tree batch size must be in 1..={MAX_CHILDREN}"
    );
    if !vm && args.prepare_children.is_none() {
        ensure!(
            args.batch_size >= 4 && args.batch_size.is_power_of_two(),
            "custom proof tree requires a power-of-two count in 4..={MAX_CHILDREN}"
        );
    }
    if let Some(path) = &args.prepare_children {
        return prepare_children(&args, path);
    }
    let destination = args.out.as_deref().filter(|_| args.keep);
    if let Some(path) = destination {
        ensure!(!path.exists(), "--keep requires a fresh output directory");
    }
    // Kept runs stage beside the destination so publishing the verified bundle is one rename.
    let parent = match destination {
        Some(path) => path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
        None => Path::new("run"),
    };
    let scratch = scratch_directory(parent)?;
    let out = scratch.path();
    if vm {
        eprintln!(
            "Preparing LeanVM for {}",
            if private_vm {
                "masked IMT client proofs"
            } else {
                "synthetic IMT preimages with non-hiding client proofs"
            }
        );
        return leanvm::run(&args, scratch, destination, private_vm);
    }
    let report_path = destination.map(|dir| dir.join("report.json"));
    let limits = args.proof_limits();
    eprintln!("Preparing circuits…");
    let environment = environment();
    print_machine(&environment, args.threads);
    let progress = Arc::new(TreeProgress::new(args.batch_size, TreeKind::Standard));
    let display = Arc::clone(&progress);
    let monitor = ProcessMonitor::start(move |peaks| {
        display.update_peaks(peaks.status_line());
    });
    let start = Instant::now();
    let parameters = Parameters::default();
    let child = args
        .from_children
        .is_none()
        .then(|| {
            PreparedMembership::for_protocol(IMT_DEPTH, parameters.clone(), args.child_protocol())
        })
        .transpose()?;
    let child_setup_ms = child.as_ref().map(|_| ms(start));
    let settings = Settings {
        depth: IMT_DEPTH,
        batch_size: 2,
        log_inv_rate: WHIR_LOG_INV_RATE,
        fold: WHIR_FOLD,
        max_codeword_cells: 1 << 29,
        ..Settings::default()
    };
    let t = Instant::now();
    let first = PreparedMaskedAggregate::with_child_protocol(
        &settings,
        parameters.clone(),
        HashBackend::Checkpoint,
        StatementFormat::CyclicPair,
        args.child_protocol(),
    )?;
    let first_setup_ms = ms(t);
    let first_key = first.export_verifier_key()?;
    let t = Instant::now();
    let merge = PreparedCyclicMerge::new(first.cyclic_verifier()?)?;
    let merge_setup_ms = ms(t);
    let key = merge.export_verifier_key()?;
    let trusted = TrustedVerifier {
        protocol: PROTOCOL.to_owned(),
        identity: merge.identity(),
        verifier_digest: verifier_key_digest(&key),
    };
    let verifier = CyclicVerifier::from_bytes(&key, &trusted.verifier_digest, &trusted.identity)?;
    let mut report = json!({
        "protocol": PROTOCOL, "environment": environment, "depth": IMT_DEPTH,
        "batch_size": args.batch_size, "jobs": limits.jobs, "parallel_children": limits.leaves, "parallel_nodes": limits.aggregates,
        "field": "Poly64/Poly192", "hash": "Keccak-256", "bound": "Johnson",
        "child_parameters": parameters, "child_protocol": args.child_protocol(), "child_identity": child.as_ref().map(PreparedMembership::identity),
        "precomputed_children": args.from_children.is_some(),
        "first_verifier_digest": verifier_key_digest(&first_key), "merge_verifier_digest": trusted.verifier_digest,
        "circuit_constructions": {"child":usize::from(child.is_some()), "first_aggregation":1, "merge":1},
        "setup_ms": {"child":child_setup_ms, "first_aggregation":first_setup_ms, "merge":merge_setup_ms},
        "geometry": {"first_aggregation":first.geometry(), "merge":merge.geometry()},
        "children": [], "first_aggregates": [], "merge_levels": [],
        "validation_work": {"extra_first_aggregates":1},
        "same_key_recursion": false, "acceptance_pass": false,
        "full_zk_established": false, "end_to_end_security_bits": null
    });
    if args.setup_only {
        let peaks = monitor.finish();
        peaks.record(&mut report);
        write_json(&out.join("report.json"), &report)?;
        finish_run(scratch, destination)?;
        let mut summary =
            json!({"setup_only":true,"report":report_path,"setup_ms":report["setup_ms"]});
        peaks.record(&mut summary);
        peaks.print();
        println!("{summary}");
        return Ok(());
    }
    write_json(&out.join("report.json"), &report)?;
    let node_dir = out.join("nodes");
    fs::create_dir(&node_dir)?;
    let input_start = Instant::now();
    let (leaves, expected) = if let Some(path) = &args.from_children {
        let public: AggregatePublic = read_json(&path.join("statement.json"))?;
        ensure!(
            public.children.len() == args.batch_size,
            "saved child count does not match --batch-size"
        );
        let leaves = public
            .children
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, public)| Leaf::Saved(StoredProof::at(path, 0, index, public)))
            .collect();
        (leaves, public)
    } else {
        let notes = membership_fixtures(IMT_DEPTH, args.batch_size, args.preimage)?;
        report["fixture_ms"] = json!(ms(input_start));
        let public = AggregatePublic {
            children: notes.iter().map(|(public, _)| public.clone()).collect(),
        };
        let leaves = notes
            .into_iter()
            .map(|(public, witness)| Leaf::Generate(public, witness))
            .collect();
        (leaves, public)
    };
    let mut timings: Vec<Vec<NodeMetrics>> =
        (0..=args.batch_size.ilog2()).map(|_| Vec::new()).collect();
    let mut sample_leaves = [None, None];
    let mut sample_pair = None;
    progress.show(if args.from_children.is_some() {
        "Aggregating saved child proofs"
    } else {
        "Proving child proofs"
    });
    let tree_start = Instant::now();
    let root = schedule::run(
        leaves,
        limits,
        |node, input| {
            progress.track(node.level, node.index, || match input {
                Input::Leaf(Leaf::Generate(public, witness)) => {
                    let (stored, metrics) = prove_child(
                        child.as_ref().expect("prepared child circuit"),
                        &node_dir,
                        node.index,
                        public,
                        witness,
                    )?;
                    Ok(Proof::Leaf(stored, Some(metrics)))
                }
                Input::Leaf(Leaf::Saved(stored)) => Ok(Proof::Leaf(stored, None)),
                Input::Pair([Proof::Leaf(left, _), Proof::Leaf(right, _)]) => {
                    let (public, proof, metrics) =
                        first.prove_for_merge(&[left.load()?, right.load()?], merge.authority())?;
                    let stored = StoredProof::write(&node_dir, 1, node.index, public, &proof)?;
                    Ok(Proof::Aggregate(stored, metrics))
                }
                Input::Pair([Proof::Aggregate(left, _), Proof::Aggregate(right, _)]) => {
                    // The prepared prover verifies its output. The root is also
                    // verified from the exported key in a fresh process.
                    let (proof, metrics) = merge.prove(&[left.load()?, right.load()?])?;
                    let stored = StoredProof::write(
                        &node_dir,
                        node.level,
                        node.index,
                        proof.public,
                        &proof.proof,
                    )?;
                    Ok(Proof::Aggregate(stored, metrics))
                }
                Input::Pair(_) => unreachable!("tree siblings use the same proof type"),
            })
        },
        |node, proof, started, finished| {
            let (started, finished) = if node.level == 0 && args.from_children.is_some() {
                // Saved inputs were available when aggregation started.
                (tree_start, tree_start)
            } else {
                (started, finished)
            };
            let (proof_ms, mut metrics) = match proof {
                Proof::Leaf(proof, metrics) => {
                    if node.index < sample_leaves.len() {
                        sample_leaves[node.index] = Some(proof.clone());
                    }
                    metrics.as_ref().map_or_else(
                        || (0.0, json!({"precomputed": true})),
                        |metrics| (metrics.witness_ms + metrics.prove_ms, json!(metrics)),
                    )
                }
                Proof::Aggregate(proof, metrics) => {
                    let details = if node.level == 1 {
                        if node.index == 0 {
                            sample_pair = Some(proof.clone());
                        }
                        json!(metrics)
                    } else {
                        json!({"children": proof.public.children.len(), "metrics": metrics})
                    };
                    (metrics.aggregation_wall_ms, details)
                }
            };
            metrics["started_ms"] =
                json!(started.duration_since(tree_start).as_secs_f64() * 1000.0);
            metrics["finished_ms"] =
                json!(finished.duration_since(tree_start).as_secs_f64() * 1000.0);
            timings[node.level].push(NodeMetrics {
                index: node.index,
                started,
                finished,
                proof_ms,
                report: metrics,
            });
        },
    )?;
    let tree_wall_ms = ms(tree_start);
    drop(child);
    for level in &mut timings {
        level.sort_unstable_by_key(|node| node.index);
    }
    let last_leaf = timings[0].iter().map(|node| node.finished).max().unwrap();
    let child_wall_ms = level_wall_ms(&timings[0]);
    let first_wall_ms = level_wall_ms(&timings[1]);
    let client_count = timings[0].len();
    let client_average_ms =
        timings[0].iter().map(|node| node.proof_ms).sum::<f64>() / client_count as f64;
    let aggregate_count = timings[1..].iter().map(Vec::len).sum::<usize>();
    let aggregate_average_ms = timings[1..]
        .iter()
        .flatten()
        .map(|node| node.proof_ms)
        .sum::<f64>()
        / aggregate_count as f64;
    let merge_times = timings[2..]
        .iter()
        .flatten()
        .map(|node| node.proof_ms)
        .collect();
    report["proof_tree_wall_ms"] = json!(tree_wall_ms);
    report["child_stage_wall_ms"] = json!(child_wall_ms);
    report["first_aggregation_wall_ms"] = json!(first_wall_ms);
    report["children"] = json!(node_reports(&timings[0]));
    report["first_aggregates"] = json!(node_reports(&timings[1]));
    let merge_level_wall_ms: Vec<_> = timings[2..]
        .iter()
        .map(|nodes| level_wall_ms(nodes))
        .collect();
    let levels: Vec<_> = timings[2..].iter().zip(&merge_level_wall_ms).map(|(nodes, wall_ms)| {
        json!({"verifier_digest": trusted.verifier_digest, "wall_ms": wall_ms, "nodes": node_reports(nodes)})
    }).collect();
    report["merge_levels"] = json!(levels);
    write_json(&out.join("report.json"), &report)?;

    ensure!(
        merge.export_verifier_key()? == key,
        "merge key changed between levels"
    );
    let Proof::Aggregate(root, _) = root else {
        unreachable!("a tree with at least four leaves has an aggregate root");
    };
    let mut proof = root.load()?;
    progress.message("Encoding and checking the final proof");
    let encoding_start = Instant::now();
    report["final_uncompressed_proof_bytes"] = json!(proof.proof.len());
    proof.proof = compact_aggregate_proof(&proof.proof)?;
    report["final_encoding_ms"] = json!(ms(encoding_start));
    report["final_proof_bytes"] = json!(proof.proof.len());
    ensure!(
        proof.public == expected,
        "final statement differs from the ordered children"
    );
    fs::write(out.join("aggregate.proof"), &proof.proof)?;
    fs::write(out.join("verifier.key"), &key)?;
    write_json(&out.join("statement.json"), &proof.public)?;
    write_json(&out.join("trusted.json"), &trusted)?;
    let t = Instant::now();
    progress.message("Verifying the root in a fresh process");
    let output = Command::new(std::env::current_exe()?)
        .args(["--verify", "--threads", &args.threads.to_string(), "--out"])
        .arg(out)
        .output()?;
    let wall_ms = ms(t);
    ensure!(
        output.status.success(),
        "fresh verifier failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    report["fresh_verifier"] = serde_json::from_slice::<Value>(&output.stdout)?;
    let aggregation_start = if args.from_children.is_some() {
        input_start
    } else {
        last_leaf
    };
    let aggregation_to_verification_ms = ms(aggregation_start);
    if args.from_children.is_some() {
        report["cold_aggregation_to_fresh_verification_ms"] = json!(ms(start));
        if args.batch_size == MAX_CHILDREN {
            report["aggregation_target_ms"] = json!(180_000);
            report["aggregation_target_met"] = json!(aggregation_to_verification_ms < 180_000.0);
        }
    }
    report["fresh_verifier_wall_ms"] = json!(wall_ms);
    report["prepared_aggregation_to_fresh_verification_ms"] = json!(aggregation_to_verification_ms);
    let t = Instant::now();
    progress.message("Checking child and authority rejection");
    let [left, right] = sample_leaves.map(Option::unwrap);
    check_authorities(
        &first,
        &merge,
        &verifier,
        &first_key,
        [left.load()?, right.load()?],
        sample_pair.unwrap().load()?,
    )?;
    let negative_checks = negative_checks(&verifier, &proof)?;
    let validation_ms = ms(t);
    drop(first);
    drop(merge);
    drop(verifier);
    fs::remove_dir_all(node_dir)?;
    report["negative_checks"] = json!(negative_checks);
    report["invalid_child_statement_rejected"] = json!(true);
    report["invalid_child_proof_rejected"] = json!(true);
    report["foreign_authority_rejected"] = json!(true);
    report["same_key_recursion"] = json!(levels.len() >= 2);
    report["acceptance_pass"] = json!(args.batch_size == 64 && levels.len() == 5);
    let run_ms = ms(start);
    report["run_wall_ms"] = json!(run_ms);
    report["validation_overhead_ms"] = json!(validation_ms);
    report["critical_path_ms"] = json!(run_ms - validation_ms);
    let peaks = monitor.finish();
    peaks.record(&mut report);
    report["average_proof_ms"] =
        json!({"client":client_average_ms,"aggregation":aggregate_average_ms});
    report["merge_times_ms"] = json!(statistics(merge_times));
    write_json(&out.join("report.json"), &report)?;
    finish_run(scratch, destination)?;
    progress.finish(peaks.status_line());
    let merge_timings = merge_level_wall_ms
        .iter()
        .map(|time| format!("{:.2} s", time / 1000.0))
        .collect::<Vec<_>>()
        .join(", ");
    eprintln!("\nWall time");
    eprintln!(
        "  Setup       {:.2} s",
        (child_setup_ms.unwrap_or_default() + first_setup_ms + merge_setup_ms) / 1000.0
    );
    eprintln!(
        "  Proof tree  {:.2} s  (up to {} proofs across levels)",
        tree_wall_ms / 1000.0,
        limits.jobs,
    );
    eprintln!(
        "    Leaves {:.2} s  ·  Pairs {:.2} s  ·  Merges {merge_timings}  (spans can overlap)",
        child_wall_ms / 1000.0,
        first_wall_ms / 1000.0,
    );
    eprintln!(
        "  All leaves ready to verified root {:.2} s  (fresh verifier {wall_ms:.0} ms)",
        aggregation_to_verification_ms / 1000.0,
    );
    eprintln!(
        "  Total       {:.2} s  (includes {:.2} s of rejection checks)",
        run_ms / 1000.0,
        validation_ms / 1000.0
    );
    eprintln!("\nAverage time per proof");
    if args.from_children.is_some() {
        eprintln!("  Client      {client_count} precomputed proofs");
    } else {
        eprintln!(
            "  Client      {:.2} s  ({client_count} leaf proofs, witness + proving)",
            client_average_ms / 1000.0
        );
    }
    eprintln!(
        "  Aggregation {:.2} s  ({aggregate_count} proofs across all pairs and merges)",
        aggregate_average_ms / 1000.0
    );
    peaks.print();
    if args.json || !io::stdout().is_terminal() {
        let mut summary = json!({
            "children": args.batch_size, "merge_levels": levels.len(), "proof_bytes": proof.proof.len(),
            "same_key_recursion": report["same_key_recursion"], "acceptance_pass": report["acceptance_pass"],
            "report": report_path, "jobs": limits.jobs,
            "parallel_children": limits.leaves, "parallel_nodes": limits.aggregates,
            "proof_tree_wall_ms": tree_wall_ms,
            "child_stage_wall_ms": child_wall_ms, "aggregation_to_verification_ms": aggregation_to_verification_ms,
            "precomputed_children": args.from_children.is_some(),
            "cold_aggregation_to_verification_ms": report["cold_aggregation_to_fresh_verification_ms"],
            "aggregation_target_met": report["aggregation_target_met"],
            "run_wall_ms": run_ms, "average_proof_ms": report["average_proof_ms"]
        });
        peaks.record(&mut summary);
        println!("{summary}");
    } else if let Some(path) = report_path {
        eprintln!("  Report      {}", path.display());
    }
    Ok(())
}

fn prove_child(
    child: &PreparedMembership,
    directory: &Path,
    index: usize,
    public: ClientPublic,
    witness: ClientWitness,
) -> Result<(StoredProof<ClientPublic>, ChildMetrics)> {
    let t = Instant::now();
    let trace = child.witness(&public, &witness)?;
    drop(witness);
    let witness_ms = ms(t);
    let t = Instant::now();
    let proof = child.prove_trace(&public, trace)?;
    let prove_ms = ms(t);
    let bytes = proof.to_bytes()?;
    let t = Instant::now();
    child.verify(&public, &MaskedMembershipProof::from_bytes(&bytes)?)?;
    let metrics = ChildMetrics {
        witness_ms,
        prove_ms,
        decode_verify_ms: ms(t),
        proof_bytes: bytes.len(),
    };
    let stored = StoredProof::write(directory, 0, index, public, &bytes)?;
    Ok((stored, metrics))
}

fn prepare_children(args: &Args, destination: &Path) -> Result<()> {
    ensure!(
        !destination.exists(),
        "--prepare-children requires a fresh directory"
    );
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let scratch = scratch_directory(parent)?;
    let report = prove_children_into(args, scratch.path())?;
    finish_run(scratch, Some(destination))?;
    println!(
        "{}",
        json!({"children": args.batch_size, "out": destination, "wall_ms": report["wall_ms"]})
    );
    Ok(())
}

fn prove_children_into(args: &Args, out: &Path) -> Result<Value> {
    let limits = args.proof_limits();
    let monitor = ProcessMonitor::start(|_| {});
    let t = Instant::now();
    let child =
        PreparedMembership::for_protocol(IMT_DEPTH, Parameters::default(), args.child_protocol())?;
    let child_setup_ms = ms(t);
    let notes = membership_fixtures(
        IMT_DEPTH,
        args.batch_size,
        args.preimage || args.backend == Some(Backend::LeanvmMasked),
    )?;
    let statement = AggregatePublic {
        children: notes.iter().map(|(public, _)| public.clone()).collect(),
    };
    eprintln!(
        "Preparing {} child proofs (up to {} at once)",
        args.batch_size, limits.leaves
    );
    let start = Instant::now();
    let mut notes = notes.into_iter().enumerate();
    let mut metrics = Vec::with_capacity(args.batch_size);
    loop {
        let batch: Vec<_> = notes.by_ref().take(limits.leaves).collect();
        if batch.is_empty() {
            break;
        }
        let proved = batch
            .into_par_iter()
            .map(|(index, (public, witness))| {
                prove_child(&child, out, index, public, witness).map(|(_, metrics)| metrics)
            })
            .collect::<Vec<_>>();
        for result in proved {
            metrics.push(result?);
        }
    }
    let mut report = json!({
        "environment": environment(), "batch_size": args.batch_size, "child_protocol": args.child_protocol(), "child_identity": child.identity(),
        "setup_ms": child_setup_ms, "wall_ms": ms(start), "parallel_children": limits.leaves,
        "children": metrics,
    });
    let peaks = monitor.finish();
    peaks.record(&mut report);
    write_json(&out.join("statement.json"), &statement)?;
    write_json(&out.join("report.json"), &report)?;
    Ok(report)
}

fn finish_run(scratch: tempfile::TempDir, destination: Option<&Path>) -> Result<()> {
    if let Some(path) = destination {
        fs::rename(scratch.path(), path)?;
    } else {
        scratch.close()?;
    }
    Ok(())
}

fn check_authorities(
    first: &PreparedMaskedAggregate,
    merge: &PreparedCyclicMerge,
    verifier: &CyclicVerifier,
    first_key: &[u8],
    original: [MaskedChildInput; 2],
    valid_pair: TreeProof,
) -> Result<()> {
    let mut malformed = original.clone();
    malformed[0].public.root[0] ^= 1;
    ensure!(
        first
            .prove_for_merge(&malformed, merge.authority())
            .is_err(),
        "invalid child statement accepted"
    );
    let mut bytes = original[0].proof.to_bytes()?;
    bytes[8] ^= 1; // Oracle commitment immediately after the version header.
    malformed[0].proof = MaskedMembershipProof::from_bytes(&bytes)?;
    ensure!(
        first
            .prove_for_merge(&malformed, merge.authority())
            .is_err(),
        "invalid child proof accepted"
    );
    drop(malformed);
    let mut foreign = merge.authority().clone();
    foreign.identity[0] ^= 1;
    let (public, proof, _) = first.prove_for_merge(&original, &foreign)?;
    let foreign_pair = TreeProof { public, proof };
    ensure!(
        CyclicVerifier::from_bytes(
            first_key,
            &verifier_key_digest(first_key),
            &first.identity()
        )
        .is_err(),
        "first authority accepted as merge authority"
    );
    ensure!(
        verifier
            .verify(&valid_pair.proof, &valid_pair.public)
            .is_err(),
        "first proof accepted as a merge proof"
    );
    ensure!(
        merge.prove(&[foreign_pair, valid_pair]).is_err(),
        "foreign carried authority accepted"
    );
    Ok(())
}

fn parse_expected_statement(value: &str) -> Result<TreeStatement> {
    let mut bytes = [0; STATEMENT_BYTES];
    hex::decode_to_slice(value.strip_prefix("0x").unwrap_or(value), &mut bytes)?;
    ensure!(
        (1..=MAX_CHILDREN).contains(&usize::from(bytes[32])),
        "a public IMT statement requires 1..={MAX_CHILDREN} client records"
    );
    Ok(TreeStatement {
        digest: bytes[..32].try_into()?,
        count: bytes[32],
    })
}

fn verify_files(
    directory: &Path,
    trusted_path: Option<&Path>,
    expected: Option<&TreeStatement>,
    monitor: ProcessMonitor,
) -> Result<()> {
    let start = Instant::now();
    let default_trust = directory.join("trusted.json");
    let trusted: TrustedVerifier = read_json(trusted_path.unwrap_or(&default_trust))?;
    let key = read_bounded(&directory.join("verifier.key"), MAX_VERIFIER_BYTES)?;
    let verifier = RootVerifier::from_trusted(&key, &trusted)?;
    let statement = match expected {
        Some(statement) => statement.clone(),
        None => TreeStatement::from_public(&read_json(&directory.join("statement.json"))?)?,
    };
    let proof = read_bounded(&directory.join("aggregate.proof"), 16 << 20)?;
    let setup_ms = ms(start);
    let t = Instant::now();
    verifier.verify_statement(&proof, &statement)?;
    let mut summary = json!({"verified":true,"children":statement.count,"statement":hex::encode(statement.bytes()),"setup_ms":setup_ms,"verify_ms":ms(t)});
    let peaks = monitor.finish();
    peaks.record(&mut summary);
    peaks.print();
    println!("{summary}");
    Ok(())
}

fn negative_checks(verifier: &CyclicVerifier, proof: &TreeProof) -> Result<Vec<&'static str>> {
    let mut checked = Vec::new();
    for case in [
        "root",
        "input tag",
        "output commitment",
        "order",
        "remove",
        "insert",
        "half",
    ] {
        let mut public = proof.public.clone();
        match case {
            "root" => public.children[0].root[0] ^= 1,
            "input tag" => public.children[0].input_tag[0] ^= 1,
            "output commitment" => public.children[0].output_commitment[0] ^= 1,
            "order" => public.children.swap(0, 1),
            "remove" => {
                public.children.pop();
            }
            "insert" => public.children.push(public.children[0].clone()),
            "half" => public.children.truncate(public.children.len() / 2),
            _ => unreachable!(),
        }
        ensure!(
            verifier.verify(&proof.proof, &public).is_err(),
            "accepted modified {case}"
        );
        checked.push(case);
    }
    let mut corrupted = proof.proof.clone();
    let middle = corrupted.len() / 2;
    corrupted[middle] ^= 1;
    ensure!(
        verifier.verify(&corrupted, &proof.public).is_err(),
        "accepted corrupted proof"
    );
    checked.push("corrupted proof");
    ensure!(
        verifier
            .verify(&proof.proof[..proof.proof.len() - 1], &proof.public)
            .is_err(),
        "accepted truncated proof"
    );
    checked.push("truncated proof");
    let mut extended = proof.proof.clone();
    extended.push(0);
    ensure!(
        verifier.verify(&extended, &proof.public).is_err(),
        "accepted trailing proof bytes"
    );
    checked.push("trailing proof bytes");
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::{Args, Limits, Parser};

    #[test]
    fn wrapped_clients_are_repeatable_and_require_one_input_format() {
        let parsed = Args::try_parse_from([
            "prove",
            "--from-wrapped-client",
            "alice",
            "--from-wrapped-client",
            "bob",
            "--checkpoint-dir",
            "nodes",
        ])
        .unwrap();
        assert_eq!(
            parsed.from_wrapped_client,
            [
                std::path::PathBuf::from("alice"),
                std::path::PathBuf::from("bob")
            ]
        );
        for other in ["--from-client", "--from-children", "--prepare-children"] {
            assert!(
                Args::try_parse_from(["prove", "--from-wrapped-client", "alice", other, "bob"])
                    .is_err()
            );
        }
        assert!(
            Args::try_parse_from(["prove", "--from-wrapped-client", "alice", "--verify"]).is_err()
        );
    }

    #[test]
    fn compact_statement_requires_trusted_verifier_metadata() {
        let statement = format!("0x{}40", "ab".repeat(32));
        let args = ["prove", "--verify", "--expected-statement", &statement];
        assert!(Args::try_parse_from(args).is_err());
        let parsed =
            Args::try_parse_from(args.into_iter().chain(["--trusted", "expected.json"])).unwrap();
        let expected = parsed.expected_statement.unwrap();
        assert_eq!(expected.digest, [0xab; 32]);
        assert_eq!(expected.count, 64);
        assert!(super::parse_expected_statement(&statement[2..66]).is_err());
        for count in ["00", "41", "ff"] {
            assert!(
                super::parse_expected_statement(&format!("{}{count}", "00".repeat(32))).is_err()
            );
        }
    }

    #[test]
    fn proof_limits_share_one_budget() {
        let limits = |extra: &[&str]| {
            Args::parse_from(
                ["prove", "--threads", "8"]
                    .into_iter()
                    .chain(extra.iter().copied()),
            )
            .proof_limits()
        };
        let expected = |jobs, leaves, aggregates| Limits {
            jobs,
            leaves,
            aggregates,
        };
        assert_eq!(limits(&[]), expected(2, 2, 2));
        assert_eq!(limits(&["-j", "3"]), expected(3, 3, 3));
        assert_eq!(
            limits(&["-j", "3", "--parallel-nodes", "1"]),
            expected(3, 3, 1)
        );
        assert_eq!(
            limits(&["-j", "3", "--parallel-children", "1"]),
            expected(3, 1, 3)
        );
        assert_eq!(
            limits(&["-j", "3", "--parallel-nodes", "7"]),
            expected(3, 3, 3)
        );
        assert_eq!(limits(&["--jobs", "12"]), expected(8, 8, 8));
        assert_eq!(limits(&["-n", "4", "-j", "8"]), expected(8, 4, 3));
    }
}
