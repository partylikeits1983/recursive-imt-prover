use std::{
    collections::HashSet,
    fs, io,
    num::NonZeroUsize,
    path::Path,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Instant,
};

use anyhow::{Context, Result, anyhow, ensure};
use leanvm::{
    Guest, Kind, Leaf, LeafShape, Output, Program, Proof, Prover, Randomness, Rate, Tree,
    TreeProof, TreeShape,
};
use leanvm_guest::PublicValues;
use rand_core::{OsRng, TryRngCore};

#[allow(dead_code)]
mod reference {
    include!("imt_reference_tree.rs.inc");
}
use reference::{Hash, Imt, commitment, input_tag, parent};

const DEPTH: usize = 32;
const RECORD_BYTES: usize = 96;
type Record = [Hash; 3];

#[derive(Clone)]
struct Witness {
    input_label: Hash,
    input_nonce: Hash,
    output_label: Hash,
    output_nonce: Hash,
    quantity: u64,
    index: u32,
    siblings: [Hash; DEPTH],
}

fn words(hash: &Hash) -> [u64; 4] {
    let (lanes, _) = hash.as_chunks::<8>();
    std::array::from_fn(|i| u64::from_le_bytes(lanes[i]))
}

impl Witness {
    fn vector() -> Self {
        Self {
            input_label: [2; 32],
            input_nonce: [7; 32],
            output_label: [3; 32],
            output_nonce: [42; 32],
            quantity: 0xfedc_ba98_7654_3210,
            index: 0xba1e_2222,
            siblings: std::array::from_fn(|i| [i as u8; 32]),
        }
    }

    fn fresh() -> Result<Self> {
        let mut secret = [[0u8; 32]; 4];
        OsRng
            .try_fill_bytes(secret.as_flattened_mut())
            .map_err(|err| anyhow!(err.to_string()))?;
        let [input_label, input_nonce, output_label, output_nonce] = secret;
        Ok(Self {
            input_label,
            input_nonce,
            output_label,
            output_nonce,
            quantity: OsRng
                .try_next_u64()
                .map_err(|err| anyhow!(err.to_string()))?,
            index: 0,
            siblings: [[0; 32]; DEPTH],
        })
    }

    fn leaf(&self) -> Hash {
        commitment(&self.input_label, &self.input_nonce, self.quantity)
    }

    fn record(&self) -> Record {
        let mut root = self.leaf();
        for (i, sibling) in self.siblings.iter().enumerate() {
            root = if (self.index >> i) & 1 == 0 {
                parent(&root, sibling)
            } else {
                parent(sibling, &root)
            };
        }
        [
            root,
            input_tag(&self.input_nonce),
            commitment(&self.output_label, &self.output_nonce, self.quantity),
        ]
    }

    fn advice(&self) -> Vec<u64> {
        [
            &self.input_label,
            &self.input_nonce,
            &self.output_label,
            &self.output_nonce,
        ]
        .into_iter()
        .flat_map(words)
        .chain([self.quantity, u64::from(self.index)])
        .chain(self.siblings.iter().flat_map(words))
        .collect()
    }
}

fn output(record: &Record) -> Output {
    let mut values = PublicValues::new();
    values.commit(&record.each_ref().map(words));
    values.digest().into()
}

fn profile(program: &Program, rate: Rate, hiding: bool) -> Result<LeafShape> {
    let stats = program.measure(&Witness::vector().advice())?;
    println!(
        "leaf_shape cycles={} padded_rows={} {}",
        stats.cycles(),
        stats.proven_rows,
        stats.details()
    );
    let shape = LeafShape::measured(&stats, rate);
    Ok(if hiding {
        shape.zero_knowledge()
    } else {
        shape
    })
}

fn make_tree(program: &Program, leaf_rate: Rate, rate: Rate, hiding: bool) -> Result<Tree<'_>> {
    let start = Instant::now();
    let tree = Tree::new(
        program,
        TreeShape {
            leaf: profile(program, leaf_rate, hiding)?,
            arity_0: 2,
            arity: 2,
            rate,
            claims: None,
        },
    )?;
    for kind in [Kind::First, Kind::Node] {
        let stats = tree.stats(kind);
        let rows: usize = stats.tables.iter().map(|table| table.rows).sum();
        println!(
            "recursive_shape {kind:?} rows={rows} committed={} {:?}",
            stats.committed, stats.tables
        );
    }
    println!(
        "reusable_setup seconds={:.3}",
        start.elapsed().as_secs_f64()
    );
    Ok(tree)
}

// Proof workers use leanVM's serial dispatch path. The pool is process-global.
fn prove_jobs<T: Send + Sync>(
    count: usize,
    jobs: usize,
    prove: impl Fn(usize) -> Result<T> + Sync,
) -> Result<Vec<T>> {
    if jobs == 1 || count <= 1 {
        return (0..count).map(prove).collect();
    }
    let next = AtomicUsize::new(0);
    let stopped = AtomicBool::new(false);
    let slots: Vec<_> = (0..count).map(|_| OnceLock::new()).collect();
    thread::scope(|scope| {
        let workers: Vec<_> = (0..jobs.min(count))
            .map(|_| {
                scope.spawn(|| {
                    while !stopped.load(Ordering::Relaxed) {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(slot) = slots.get(index) else { break };
                        match prove(index) {
                            Ok(proof) => {
                                let _ = slot.set(proof);
                            }
                            Err(error) => {
                                stopped.store(true, Ordering::Relaxed);
                                return Err(error);
                            }
                        }
                    }
                    Ok(())
                })
            })
            .collect();
        let mut result = Ok(());
        for worker in workers {
            let outcome = worker.join().expect("proof worker panicked");
            result = result.and(outcome);
        }
        result
    })?;
    slots
        .into_iter()
        .map(|slot| {
            slot.into_inner()
                .context("proof worker stopped before completing its job")
        })
        .collect()
}

fn leaves(
    program: &Program,
    count: usize,
    jobs: usize,
    rate: Rate,
    hiding: bool,
    dir: &Path,
) -> Result<()> {
    let shape = profile(program, rate, hiding)?;
    let mut tree = Imt::new(DEPTH)?;
    let fixtures = std::env::var_os("IMT_BENCH_PUBLIC_FIXTURES").is_some();
    let mut witnesses = (0..count)
        .map(|i| {
            if fixtures {
                let mut witness = Witness::vector();
                witness.input_nonce[0] = i as u8;
                Ok(witness)
            } else {
                Witness::fresh()
            }
        })
        .collect::<Result<Vec<_>>>()?;
    for witness in &mut witnesses {
        witness.index = tree.append(witness.leaf())?;
    }
    for witness in &mut witnesses {
        witness.siblings = tree
            .path(witness.index)?
            .try_into()
            .map_err(|_| anyhow!("unexpected depth"))?;
    }
    let records = prove_jobs(count, jobs, |i| {
        let witness = &witnesses[i];
        let record = witness.record();
        ensure!(record[0] == tree.root(), "reference tree mismatch");
        println!("stage client index={i}");
        let start = Instant::now();
        let prover = Prover::new(rate);
        let prover = if hiding {
            prover.zero_knowledge(Randomness::Os)
        } else {
            prover
        };
        let run = prover.prove(program, &witness.advice())?;
        ensure!(
            run.output == output(&record),
            "guest disagreed with the reference statement"
        );
        ensure!(
            LeafShape::of(&run.proof)? == shape,
            "client-dependent proof shape"
        );
        let bytes = run.proof.to_bytes();
        let elapsed = start.elapsed().as_secs_f64();
        program.verify(run.output, &Proof::from_bytes(&bytes)?)?;
        let proof_bytes = bytes.len();
        fs::write(dir.join(format!("leaf-{i}.lvm")), bytes)?;
        println!("client index={i} proving_seconds={elapsed:.3} bytes={proof_bytes}");
        Ok(record)
    })?;
    let bytes: Vec<_> = records.into_iter().flatten().flatten().collect();
    fs::write(dir.join("records.bin"), bytes)?;
    Ok(())
}

fn records(path: &Path, count: usize) -> Result<Vec<Record>> {
    let bytes = fs::read(path)?;
    ensure!(
        bytes.len() == count * RECORD_BYTES,
        "unexpected public record count"
    );
    let (fields, _) = bytes.as_chunks::<32>();
    let records = fields.as_chunks::<3>().0;
    let mut tags = HashSet::with_capacity(count);
    ensure!(
        records.iter().all(|record| tags.insert(record[1])),
        "duplicate input tag in public records"
    );
    Ok(records.to_vec())
}

fn prove_tree(tree: &Tree<'_>, count: usize, jobs: usize, dir: &Path) -> Result<()> {
    let start = Instant::now();
    println!("stage receive");
    let records = records(&dir.join("records.bin"), count)?;
    let proofs = (0..count)
        .map(|i| {
            Ok(Proof::from_bytes(&fs::read(
                dir.join(format!("leaf-{i}.lvm")),
            )?)?)
        })
        .collect::<Result<Vec<_>>>()?;
    let leaves = proofs
        .iter()
        .zip(&records)
        .map(|(proof, record)| Leaf::new(proof, output(record)))
        .collect::<Vec<_>>();
    println!(
        "stage received seconds={:.3}",
        start.elapsed().as_secs_f64()
    );
    let mut level = prove_jobs(leaves.len().div_ceil(2), jobs, |i| {
        let left = leaves[2 * i];
        let right = leaves.get(2 * i + 1).copied().unwrap_or(left);
        println!("stage first_parent index={i}");
        let stage = Instant::now();
        let proof = tree.prove_first(&[left, right])?;
        println!(
            "stage first_parent_done index={i} seconds={:.3}",
            stage.elapsed().as_secs_f64()
        );
        Ok(proof)
    })?;
    let mut depth = 1;
    while level.len() > 1 {
        println!("stage merge depth={depth}");
        let stage = Instant::now();
        level = prove_jobs(level.len().div_ceil(2), jobs, |index| {
            let first = 2 * index;
            let pair = &level[first..(first + 2).min(level.len())];
            println!("stage merge_node depth={depth} index={index}");
            let proof = if let [last] = pair {
                tree.prove_node(&[last.clone(), last.clone()])?
            } else {
                tree.prove_node(pair)?
            };
            println!("stage merge_node_done depth={depth} index={index}");
            Ok(proof)
        })?;
        println!(
            "stage merge_done depth={depth} seconds={:.3}",
            stage.elapsed().as_secs_f64()
        );
        depth += 1;
    }
    let bytes = level[0].to_bytes();
    fs::write(dir.join("parent.lvm"), &bytes)?;
    println!(
        "stage saved bytes={} seconds={:.3}",
        bytes.len(),
        start.elapsed().as_secs_f64()
    );
    Ok(())
}

fn padded_outputs(records: &[Record]) -> Vec<Output> {
    let mut outputs: Vec<_> = records.iter().map(output).collect();
    let mut width = 1;
    let total = outputs.len().max(2).next_power_of_two();
    while width < total {
        if !outputs.len().is_multiple_of(2 * width) {
            outputs.extend_from_within(outputs.len() - width..);
        }
        width *= 2;
    }
    outputs
}

fn verify_tree(tree: &Tree<'_>, count: usize, dir: &Path, records_path: &Path) -> Result<()> {
    println!("stage native_verify clients={count}");
    let bytes = fs::read(dir.join("parent.lvm"))?;
    let outputs = padded_outputs(&records(records_path, count)?);
    let start = Instant::now();
    tree.verify(&TreeProof::from_bytes(&bytes)?, &outputs)?;
    println!(
        "stage verified bytes={} native_seconds={:.3}",
        bytes.len(),
        start.elapsed().as_secs_f64()
    );
    Ok(())
}

fn check_vector(program: &Program, rate: Rate, hiding: bool) -> Result<()> {
    let witness = Witness::vector();
    let record = witness.record();
    let expected = output(&record);
    let same_shape = profile(program, rate, hiding)?;
    let prover = Prover::new(rate);
    let prover = if hiding {
        prover.zero_knowledge(Randomness::Os)
    } else {
        prover
    };
    let proved = prover.prove(program, &witness.advice())?;
    program.verify(expected, &proved.proof)?;
    for i in 0..5 {
        let mut changed = witness.clone();
        let mut wrong = record;
        match i {
            0 => changed.index ^= 1,
            1 => changed.siblings[31][31] ^= 1,
            2 => wrong[1] = input_tag(&[8; 32]),
            3 => {
                wrong[2] = commitment(
                    &witness.output_label,
                    &witness.output_nonce,
                    witness.quantity + 1,
                );
            }
            4 => changed.index ^= u32::MAX,
            _ => unreachable!(),
        }
        let run = prover.prove(program, &changed.advice())?;
        ensure!(
            LeafShape::of(&run.proof)? == same_shape,
            "shape differs for vector mutation {i}"
        );
        ensure!(
            program.verify(output(&wrong), &run.proof).is_err(),
            "accepted vector mutation {i}"
        );
    }
    println!("vector and five rejection cases verified");
    Ok(())
}

fn audit(
    program: &Program,
    elf: &[u8],
    leaf_rate: Rate,
    parent_rate: Rate,
    dir: &Path,
) -> Result<()> {
    let tree = make_tree(program, leaf_rate, parent_rate, true)?;
    let parent = TreeProof::from_bytes(&fs::read(dir.join("parent.lvm"))?)?;
    let original = records(&dir.join("records.bin"), 2)?;
    let outputs: Vec<_> = original.iter().map(output).collect();
    tree.verify(&parent, &outputs)?;
    for field in 0..3 {
        let mut records = original.clone();
        records[0][field][0] ^= 1;
        let altered: Vec<_> = records.iter().map(output).collect();
        ensure!(
            tree.verify(&parent, &altered).is_err(),
            "accepted changed field {field}"
        );
    }
    ensure!(
        tree.verify(&parent, &[outputs[1], outputs[0]]).is_err(),
        "accepted reordering"
    );
    ensure!(
        tree.verify(&parent, &outputs[..1]).is_err(),
        "accepted an omitted record"
    );

    let raw = fs::read(dir.join("leaf-0.lvm"))?;
    let mut altered = raw.clone();
    *altered.last_mut().context("empty leaf proof")? ^= 1;
    let corrupted = Proof::from_bytes(&altered)?;
    let proof = Proof::from_bytes(&raw)?;
    let leaf = Leaf::new(&proof, outputs[0]);
    ensure!(
        tree.prove_first(&[Leaf::new(&corrupted, outputs[0]), leaf])
            .is_err(),
        "accepted corrupted leaf opening"
    );

    let witness = Witness::vector();
    let expected = output(&witness.record());
    let plain = Prover::new(leaf_rate).prove(program, &witness.advice())?;
    ensure!(
        tree.prove_first(&[Leaf::new(&plain.proof, expected), leaf])
            .is_err(),
        "accepted a plain leaf"
    );
    let mut relabeled = plain.proof.to_bytes();
    relabeled[..6].copy_from_slice(&raw[..6]);
    if let Ok(proof) = Proof::from_bytes(&relabeled) {
        ensure!(
            tree.prove_first(&[Leaf::new(&proof, expected), leaf])
                .is_err(),
            "accepted a relabeled leaf"
        );
    }

    let Guest {
        text,
        entry_pc,
        image,
        log_ram,
        log_advice,
    } = Guest::from_elf(elf)?;
    let foreign = Program::new(&text, entry_pc, image, log_ram, log_advice + 1)?;
    let run = Prover::new(leaf_rate)
        .zero_knowledge(Randomness::Os)
        .prove(&foreign, &witness.advice())?;
    ensure!(
        run.output == expected && program.digest() != foreign.digest(),
        "foreign program fixture changed the relation"
    );
    ensure!(
        LeafShape::of(&run.proof)? == profile(program, leaf_rate, true)?,
        "foreign fixture has another shape"
    );
    ensure!(
        tree.prove_first(&[Leaf::new(&run.proof, expected), leaf])
            .is_err(),
        "accepted a foreign program's leaf"
    );
    let foreign_tree = make_tree(&foreign, leaf_rate, parent_rate, true)?;
    ensure!(
        foreign_tree.verify(&parent, &outputs).is_err(),
        "accepted root under another program"
    );
    println!(
        "audit rejected record mutations, corrupted opening, plain and relabeled leaves, and foreign program"
    );
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let [
        _,
        cmd,
        elf,
        count,
        threads,
        profile,
        leaf_rate,
        parent_rate,
        dir,
        extra @ ..,
    ] = args.as_slice()
    else {
        anyhow::bail!(
            "usage: imt_record COMMAND ELF COUNT THREADS plain|hiding LEAF_LOG_INV_RATE PARENT_LOG_INV_RATE DIRECTORY [RECORDS]"
        );
    };
    let count: usize = count.parse()?;
    ensure!((1..=64).contains(&count), "count must be in 1..=64");
    ensure!(
        extra.is_empty() || (extra.len() == 1 && cmd == "verify"),
        "only verify accepts an optional records path"
    );
    let threads = threads.parse::<NonZeroUsize>()?;
    let max_jobs = match cmd.as_str() {
        "leaves" => count,
        "prove" => count.div_ceil(2),
        _ => 1,
    };
    let jobs = if max_jobs > 1 {
        std::env::var("IMT_BENCH_PROOF_JOBS")
            .ok()
            .map(|value| value.parse::<NonZeroUsize>())
            .transpose()?
            .unwrap_or(NonZeroUsize::MIN)
            .get()
            .min(threads.get())
            .min(max_jobs)
    } else {
        1
    };
    let pool_threads = if jobs == 1 {
        threads
    } else {
        NonZeroUsize::MIN
    };
    parallel::init_with_threads(pool_threads)
        .map_err(|shape| anyhow!("could not pin threads: {shape:?}"))?;
    bench::init_tracing_from_env();
    let elf = fs::read(elf)?;
    let program = Program::from_elf(&elf)?;
    let hiding = match profile.as_str() {
        "hiding" => true,
        "plain" => false,
        _ => anyhow::bail!("unknown leaf profile"),
    };
    let leaf_rate = Rate::new(leaf_rate.parse()?)?;
    let parent_rate = Rate::new(parent_rate.parse()?)?;
    let dir = Path::new(dir);
    println!(
        "program={:02x?} threads={threads} jobs={jobs} threads_per_proof={pool_threads} profile={profile}",
        program.digest()
    );
    match cmd.as_str() {
        "leaves" => leaves(&program, count, jobs, leaf_rate, hiding, dir),
        "vector" => check_vector(&program, leaf_rate, hiding),
        "audit" => audit(&program, &elf, leaf_rate, parent_rate, dir),
        "inspect" | "prove" | "verify" => {
            let tree = make_tree(&program, leaf_rate, parent_rate, hiding)?;
            if cmd == "inspect" {
                return Ok(());
            }
            println!("ready");
            let mut line = String::new();
            io::stdin()
                .read_line(&mut line)
                .context("waiting for benchmark start")?;
            ensure!(line.trim() == "go", "missing benchmark start signal");
            if cmd == "prove" {
                prove_tree(&tree, count, jobs, dir)
            } else {
                let path = extra
                    .first()
                    .map_or_else(|| dir.join("records.bin"), Into::into);
                verify_tree(&tree, count, dir, &path)
            }
        }
        _ => anyhow::bail!("unknown command"),
    }?;
    println!("peak_rss_bytes={}", bench::peak_rss_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_keeps_the_unique_client_prefix_for_every_batch_size() {
        let all: Vec<Record> = (0..64).map(|i| [[0; 32], [i; 32], [0; 32]]).collect();
        for count in 1..=all.len() {
            let records = &all[..count];
            let padded = padded_outputs(records);
            assert_eq!(padded.len(), count.max(2).next_power_of_two());
            assert!(
                padded[..count]
                    .iter()
                    .copied()
                    .eq(records.iter().map(output))
            );
            let mut seen = HashSet::new();
            let first_repeat = padded.iter().position(|value| !seen.insert(value));
            assert_eq!(first_repeat, (padded.len() > count).then_some(count));
        }
    }
}
