//! Measure a hiding prime-field FRI proof of the same 32-level preimage relation.
mod air;
mod algebra;
mod batch_dot;
mod binding;
mod challenger;
mod clients;
mod commitments;
mod entropy;
mod export;
mod fold;
mod fs;
mod gate_page;
mod guest;
#[cfg(test)]
mod privacy;
mod record;
mod row_dot;
mod sliced;
mod trace_openings;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use anyhow::{Result, ensure};
use clap::Parser;
use entropy::{HidingFriPcs, MerkleTreeHidingMmcs};
use p3_air::BaseAir;
use p3_baby_bear::BabyBear;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::PrimeCharacteristicRing;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::extension::BinomialExtensionField;
use p3_fri::FriParameters;
use p3_keccak::Keccak256Hash;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, SerializingHasher};
use p3_uni_stark::{
    AirLayout, OpeningShape, Proof, ProvenSecurity, StarkConfig, StarkOpeningLayout,
    StarkSecurityParams, prove, verify,
};
use recursive_imt_prover::binary::IMT_DEPTH;
use recursive_imt_prover::binary::tree::{Imt, preimage_leaf};

use air::MembershipAir;
use challenger::Challenger;

const EXTENSION: usize = 8;
const SALT_FIELDS: usize = 9;
const TRACE_BATCH: usize = StarkOpeningLayout::new(true).trace;
const ROW_TAG: &[u8; 16] = b"IMT-FRI-ROW-V01!";
const NODE_TAG: &[u8; 16] = b"IMT-FRI-NOD-V01!";
type Challenge = BinomialExtensionField<BabyBear, EXTENSION>;

#[derive(Clone)]
struct TaggedKeccak {
    tag: &'static [u8],
    audit: Option<Arc<trace_openings::VerifierHashes>>,
}

impl CryptographicHasher<u8, [u8; 32]> for TaggedKeccak {
    fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 32] {
        let framed = self.tag.iter().copied().chain(input);
        if let Some(audit) = &self.audit {
            let bytes: Vec<_> = framed.collect();
            let digest = Keccak256Hash.hash_slice(&bytes);
            audit.record(self.tag, &bytes, digest);
            digest
        } else {
            Keccak256Hash.hash_iter(framed)
        }
    }
}

type Mmcs = MerkleTreeHidingMmcs<
    BabyBear,
    u8,
    SerializingHasher<TaggedKeccak>,
    CompressionFunctionFromHasher<TaggedKeccak, 2, 32>,
    2,
    32,
    SALT_FIELDS,
>;
type ChallengeMmcs = ExtensionMmcs<BabyBear, Challenge, Mmcs>;
type Pcs = HidingFriPcs<BabyBear, Radix2DitParallel<BabyBear>, Mmcs, ChallengeMmcs>;
type InnerChallenger = SerializingChallenger32<BabyBear, HashChallenger<u8, TaggedKeccak, 32>>;
type Config = StarkConfig<Pcs, Challenge, Challenger>;

fn setup(
    air: &MembershipAir,
    log_blowup: usize,
    audit: Option<Arc<trace_openings::VerifierHashes>>,
) -> Result<(Config, StarkSecurityParams)> {
    let hash = |tag| TaggedKeccak {
        tag,
        audit: audit.clone(),
    };
    let mmcs = Mmcs::new(
        SerializingHasher::new(hash(ROW_TAG)),
        CompressionFunctionFromHasher::new(hash(NODE_TAG)),
        0,
    );
    let mut fri = FriParameters {
        log_blowup,
        log_final_poly_len: 0,
        max_log_arity: 2,
        num_queries: 1,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs: ChallengeMmcs::new(mmcs.clone()),
    };
    // floor(log2((2^31 - 2^27 + 1)^8)) = 247. The hash cap is classical.
    let mut security = StarkSecurityParams::from_air::<BabyBear, Challenge, _>(
        fri.security_regime(),
        air,
        AirLayout::from_air::<BabyBear>(air),
        TwoAdicMultiplicativeCoset::new(BabyBear::ONE, air.height().ilog2() as usize).unwrap(),
        247,
        128,
        2,
        OpeningShape::hiding(EXTENSION),
        fri.grinding_sites(),
    );
    for n in 1..=air.height() / 2 - 2 * EXTENSION {
        security.fri_num_queries = n;
        if ProvenSecurity::compute_from_proof(air.degree_bits(), &security).security_bits() >= 128 {
            fri.num_queries = n;
            let pcs = Pcs::new(Radix2DitParallel::default(), mmcs, fri, EXTENSION);
            let config = Config::new(
                pcs,
                Challenger {
                    inner: InnerChallenger::from_hasher(
                        if air.height() == air::HEIGHT {
                            vec![log_blowup as u8]
                        } else {
                            vec![log_blowup as u8, if air.record { 2 } else { 1 }]
                        },
                        hash(fs::TAG),
                    ),
                    audit,
                },
            );
            return Ok((config, security));
        }
    }
    anyhow::bail!("no 128-bit proven-round profile within the opening budget")
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum AlgebraPart {
    Air,
    Openings,
}

#[derive(Clone, Parser)]
#[command(group(clap::ArgGroup::new("client_operation").args(["record_clients","witness_file","verify_clients"])))]
struct Options {
    /// Prove and save N distinct privacy-pool client proofs and their ordered public statements.
    #[arg(long, value_parser=clap::value_parser!(u8).range(1..=64), requires="client_dir", conflicts_with="verify_clients")]
    record_clients: Option<u8>,
    /// Prove one private record witness supplied locally as JSON. Use '-' for standard input.
    #[arg(long, requires = "client_dir")]
    witness_file: Option<std::path::PathBuf>,
    /// Verify saved record proofs against the ordered statement list in a new process.
    #[arg(long, requires = "client_dir")]
    verify_clients: bool,
    /// Prepare all binary LeanVM recursion tasks from saved record proofs in a new directory.
    #[arg(long, requires = "verify_clients")]
    prepare_leanvm: Option<std::path::PathBuf>,
    /// New output directory for generation, or existing directory for verification.
    #[arg(
        long,
        required_if_eq("verify_clients", "true"),
        requires = "client_operation"
    )]
    client_dir: Option<std::path::PathBuf>,
    /// Spread each Keccak round over sixteen four-bit slices.
    #[arg(long)]
    sliced: bool,
    /// Log2 of the FRI evaluation-domain expansion. Queries are sized for each profile.
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(3..=5))]
    log_blowup: u8,
    /// Generate and verify a binary leanVM proof of the trace-row Merkle authentications.
    #[arg(long)]
    prove_trace_openings: bool,
    /// Derive Plonky3 challenges and authenticate all input and FRI commitments in leanVM.
    #[arg(long)]
    prove_commitments: bool,
    /// Bind both prime arithmetic input tables to the exact Fiat–Shamir transcript and authenticated rows.
    #[arg(
        long,
        requires = "prove_commitments",
        conflicts_with = "fri_rows_per_guest"
    )]
    bind_arithmetic: bool,
    /// Check a page of the fixed OOD or PCS arithmetic circuit in LeanVM.
    #[arg(long, requires = "prove_commitments", value_enum)]
    algebra_part: Option<AlgebraPart>,
    /// Gate count per page. A power of two from 1 to 1024.
    #[arg(long, default_value_t = 128)]
    algebra_page_size: usize,
    /// Prove only this zero-based arithmetic page. Omit to prove all pages.
    #[arg(long, requires = "algebra_part")]
    algebra_page: Option<usize>,
    /// Also verify every FRI interpolation in chunks of this many Fiat-Shamir queries.
    #[arg(long, requires="prove_commitments",value_parser=clap::value_parser!(u8).range(1..=128))]
    fri_rows_per_guest: Option<u8>,
    /// Prove the eight-coordinate batching dot product of one full queried main trace row.
    #[arg(long)]
    prove_row_dot: bool,
    /// Measure a prefix of that same row to isolate the cost of column count.
    #[arg(long, requires = "prove_row_dot")]
    row_dot_columns: Option<usize>,
    /// Share the weight lookup tables across all queried trace rows.
    #[arg(long, requires = "prove_row_dot")]
    batch_row_dots: bool,
    /// Check all trace-row paths and their full arithmetic together in a single leanVM guest.
    #[arg(long, requires_all = ["sliced","prove_row_dot"], conflicts_with_all = ["batch_row_dots","row_dot_columns"])]
    authenticate_row_dots: bool,
    /// Split the authenticated rows across execution proofs to limit prover memory.
    #[arg(long, requires = "authenticate_row_dots",value_parser=clap::value_parser!(u16).range(1..))]
    rows_per_guest: Option<u16>,
    /// Bound memory by proving consecutive column ranges separately, then check each row sum natively.
    #[arg(long, requires = "batch_row_dots", value_parser = clap::value_parser!(u16).range(1..))]
    row_dot_chunk_columns: Option<u16>,
}

fn main() -> Result<()> {
    let options = Options::parse();
    let log_blowup = usize::from(options.log_blowup);
    if let Some(dir) = &options.client_dir {
        return clients::run(dir, options.record_clients, log_blowup, &options);
    }
    let air = if options.sliced {
        MembershipAir::sliced()
    } else {
        MembershipAir::new()
    };
    let (config, security) = setup(&air, log_blowup, None)?;
    // Public benchmark fixture. All indices, siblings and preimages stay out of the public inputs.
    let preimage = [0x63; 32];
    let mut tree = Imt::new(IMT_DEPTH)?;
    tree.append(preimage_leaf(&[0x15; 32]))?;
    let index = tree.append(preimage_leaf(&preimage))?;
    let siblings = tree.path(index)?.try_into().expect("fixed-depth tree");
    let root = tree.root();
    let public = air::public_root(&root);
    let start = Instant::now();
    let trace = air::trace(&air, &preimage, index, &siblings);
    let trace_time = start.elapsed();
    let proof = prove(&config, &air, trace, &public)?;
    let proved = start.elapsed();
    ensure!(
        proof.degree_bits == air.degree_bits(),
        "unexpected committed degree"
    );
    let bound = proof.proven_security(&security);
    ensure!(bound.security_bits() >= 128, "soundness model below target");
    let bytes = postcard::to_allocvec(&proof)?;
    let row_openings = &proof.opening_proof.1.input_openings;
    let opening_lengths = row_openings
        .iter()
        .map(|batch| postcard::to_allocvec(&batch.opened_values).map(|v| v.len()))
        .collect::<Result<Vec<_>, _>>()?;
    let (verifier, _) = setup(&air, log_blowup, None)?;
    let (mut decoded, remaining): (Proof<Config>, _) = postcard::take_from_bytes(&bytes)?;
    ensure!(
        remaining.is_empty() && decoded.degree_bits == air.degree_bits(),
        "unexpected proof format"
    );
    let start = Instant::now();
    verify(&verifier, &air, &decoded, &public)?;
    let verified = start.elapsed();
    let audit = Arc::new(trace_openings::VerifierHashes::default());
    let (counted, _) = setup(&air, log_blowup, Some(audit.clone()))?;
    verify(&counted, &air, &decoded, &public)?;
    if options.prove_trace_openings {
        trace_openings::prove(&decoded, &audit, &air, log_blowup)?;
    }
    if options.prove_commitments {
        commitments::prove(
            &decoded,
            &audit,
            &air,
            security.fri_num_queries,
            &[root],
            &options,
            None,
        )?;
    }
    if options.prove_row_dot {
        row_dot::prove(
            &decoded,
            &audit,
            air.width(),
            options.row_dot_columns,
            options.batch_row_dots,
            options.row_dot_chunk_columns.map(usize::from),
            options.authenticate_row_dots.then_some((
                log_blowup + air.degree_bits(),
                options.rows_per_guest.map(usize::from),
            )),
        )?;
    }
    let mut wrong_root = root;
    wrong_root[31] ^= 0x80;
    ensure!(
        verify(&verifier, &air, &decoded, &air::public_root(&wrong_root)).is_err(),
        "accepted wrong root"
    );
    decoded.opening_proof.1.input_openings[TRACE_BATCH].opened_values[0][0][0] += BabyBear::ONE;
    ensure!(
        verify(&verifier, &air, &decoded, &public).is_err(),
        "accepted altered opening"
    );
    println!(
        "trace={}x{} log_blowup={log_blowup} constraints={} queries={} proven_udr_bits={} proven_ldr_bits={}",
        air.height(),
        air.width(),
        security.num_constraints,
        security.fri_num_queries,
        bound.unique_decoding_bits,
        bound.list_decoding_bits
    );
    println!(
        "trace_gen={trace_time:.3?} prove_including_trace={proved:.3?} native_verify={verified:.3?} proof_bytes={} input_opened_row_bytes={opening_lengths:?} verifier_keccak_permutations={}",
        bytes.len(),
        audit.permutations.load(Ordering::Relaxed)
    );
    Ok(())
}
