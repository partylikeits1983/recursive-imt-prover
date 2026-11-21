//! Compile Plonky3's three fixed transcript descriptions into the binary guest.
use super::{
    Challenge, Config, EXTENSION, MembershipAir, air,
    trace_openings::{VerifierHashes, cells},
};
use anyhow::{Context, Result, ensure};
use p3_air::BaseAir;
use p3_baby_bear::BabyBear;
use p3_challenger::{
    CanObserve,
    fs::{DomainSeparator, FieldUnit},
};
use p3_field::{BasedVectorSpace, PrimeField32};
use p3_fri::{FriShape, PcsShape};
use p3_uni_stark::{Proof, StarkShape};
use recursive_imt_prover::binary::tree::{Hash, keccak};
use std::fmt::Write;
use verifier::E;

pub const TAG: &[u8] = b"imt/prime-fri/v1/fs";
type Hints = Vec<(String, Vec<Vec<E>>)>;

#[derive(Default)]
struct Seed(Vec<u8>);
impl CanObserve<BabyBear> for Seed {
    fn observe(&mut self, value: BabyBear) {
        self.0.extend(value.to_unique_u32().to_le_bytes());
    }
}
fn seed(domain: DomainSeparator<FieldUnit<BabyBear>>) -> Vec<u8> {
    let mut bytes = Seed::default();
    domain.seed(&mut bytes);
    bytes.0
}

// All frame code and lengths are determined by the AIR and protocol profile.
// Only the large array of serialized OOD evaluations is provided as prepacked cells.
enum Part<'a> {
    Fixed(&'a [u8]),
    Word(&'a str),
}
fn frame(tag: &[u8], name: &str, parts: &[Part<'_>], payload_len: usize) -> (String, usize) {
    let mut args = Vec::new();
    let mut fixed = tag.to_vec();
    let mut chunks = Vec::<(usize, String)>::new();
    let mut code = String::new();
    for part in parts {
        match part {
            Part::Fixed(bytes) => fixed.extend_from_slice(bytes),
            Part::Word(var) => {
                args.push(*var);
                writeln!(
                    code,
                    "    bytes_{var} = StackBuf(16)\n    fs_bytes({var}, bytes_{var})"
                )
                .unwrap();
                for j in 0..16 {
                    chunks.push((fixed.len(), format!("bytes_{var}[{j}]")));
                    fixed.push(0);
                }
            }
        }
    }
    let prefix = fixed.len();
    fixed.resize(prefix.next_multiple_of(16), 0);
    let words = (prefix + payload_len).div_ceil(16);
    writeln!(code, "    message = StackBuf({words})").unwrap();
    if payload_len > 0 {
        let first = prefix / 16;
        let head = prefix % 16;
        let tail = (prefix + payload_len) % 16;
        let n = words - first;
        writeln!(
            code,
            "    openings = StackBuf({n})\n    hint_witness(openings, \"fs_openings\")"
        )
        .unwrap();
        for (i, range) in [
            (0, 0..head),
            (n - 1, if tail == 0 { 16..16 } else { tail..16 }),
        ] {
            if !range.is_empty() {
                writeln!(
                    code,
                    "    edge_{i} = StackBuf(16)\n    fs_bytes(openings[{i}], edge_{i})"
                )
                .unwrap();
                for j in range {
                    writeln!(code, "    assert edge_{i}[{j}] == 0").unwrap();
                }
            }
        }
        let start = usize::from(head != 0);
        writeln!(code,"    opening_id = StackBuf(2)\n    keccak_cells(openings, opening_id)\n    for k in unroll({start}, {n}):\n        message[{first}+k] = openings[k]").unwrap();
    }
    for (i, bytes) in fixed.as_chunks::<16>().0.iter().enumerate() {
        let mut terms = vec![u128::from_le_bytes(*bytes).to_string()];
        for (offset, var) in chunks.iter().filter(|(off, _)| off / 16 == i) {
            terms.push(format!("{} * {var}", 1u128 << (8 * (offset % 16))));
        }
        if payload_len > 0 && i == prefix / 16 {
            terms.push("openings[0]".to_owned());
        }
        writeln!(code, "    message[{i}] = {}", terms.join(" + ")).unwrap();
    }
    let extra = if payload_len > 0 {
        ", opening_id[0], opening_id[1]"
    } else {
        ""
    };
    writeln!(code,"    out = StackBuf(2)\n    keccak_cells(message, out, len={})\n    return out[0], out[1]{extra}",prefix+payload_len).unwrap();
    (
        format!("def {name}({}):\n{code}\n", args.join(", ")),
        prefix % 16,
    )
}

fn ext_bytes(v: &Challenge, montgomery: bool) -> Vec<u8> {
    v.as_basis_coefficients_slice()
        .iter()
        .flat_map(|f: &BabyBear| {
            if montgomery {
                f.to_unique_u32()
            } else {
                f.as_canonical_u32()
            }
            .to_le_bytes()
        })
        .collect()
}

pub(super) fn opening_values(
    proof: &Proof<Config>,
    width: usize,
    chunks: usize,
) -> Result<Vec<Vec<Vec<Vec<Challenge>>>>> {
    let o = &proof.opened_values;
    let random = o.random.as_ref().context("missing randomized opening")?;
    let next = o.trace_next.as_ref().context("missing next row")?;
    ensure!(
        random.len() == EXTENSION
            && o.trace_local.len() == width
            && next.len() == width
            && o.quotient_chunks.len() == chunks
            && o.quotient_chunks.iter().all(|q| q.len() == EXTENSION),
        "invalid claimed opening geometry"
    );
    let openings = vec![
        vec![vec![random]],
        vec![vec![&o.trace_local, next]],
        o.quotient_chunks.iter().map(|v| vec![v]).collect(),
    ];
    let masks = &proof.opening_proof.0;
    ensure!(openings.len() == masks.len(), "wrong masking rounds");
    let mut result = Vec::new();
    for (round, masked) in openings.into_iter().zip(masks) {
        ensure!(round.len() == masked.len(), "wrong masking matrices");
        let mut matrices = Vec::new();
        for (matrix, salts) in round.into_iter().zip(masked) {
            ensure!(matrix.len() == salts.len(), "wrong masking points");
            let mut points = Vec::new();
            for (values, extra) in matrix.into_iter().zip(salts) {
                ensure!(extra.len() == EXTENSION, "wrong masking width");
                points.push(values.iter().chain(extra).copied().collect());
            }
            matrices.push(points);
        }
        result.push(matrices);
    }
    Ok(result)
}

pub struct Transcript {
    pub code: String,
    pub hints: Hints,
    pub seal: Hash,
    pub statement: Hash,
    pub head: usize,
}

impl Transcript {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        proof: &Proof<Config>,
        audit: &VerifierHashes,
        air: &MembershipAir,
        blowup: usize,
        count: usize,
        chunks: usize,
        public: &[Hash],
        roots: &[Hash],
    ) -> Result<Self> {
        use Part::{Fixed, Word};
        let degree = air.degree_bits();
        let depth = degree + blowup;
        let folds = degree.div_ceil(2);
        ensure!(roots.len() == 3 + folds, "invalid commitment count");
        let stark = StarkShape::new::<BabyBear, _>(air, 0, degree, degree - 1, chunks, true, 0);
        let widths = vec![
            vec![vec![2 * EXTENSION]],
            vec![vec![air.width() + EXTENSION; 2]],
            vec![vec![2 * EXTENSION]; chunks],
        ];
        let payload_len = widths.iter().flatten().flatten().sum::<usize>() * 4 * EXTENSION;
        let pcs = PcsShape {
            claimed_evaluation_counts: widths,
            batch_pow_bits: 0,
        };
        let fri = FriShape {
            log_arities: (0..folds).map(|i| 2.min(degree - 2 * i)).collect(),
            final_poly_len: 1,
            commit_pow_bits: 0,
            query_pow_bits: 0,
            num_queries: count,
            index_bits: depth,
            log_blowup: blowup,
            max_log_arity: 2,
        };
        let mut initial = vec![blowup as u8];
        if air.height() != air::HEIGHT {
            initial.push(if air.record { 2 } else { 1 });
        }
        initial.extend(seed(stark.domain_separator::<BabyBear, Challenge>()));
        let pcs = seed(pcs.domain_separator::<BabyBear, Challenge>());
        let fri = seed(fri.domain_separator::<BabyBear, Challenge>());
        let fields = if air.record { 3 } else { 1 };
        ensure!(public.len() == fields, "unexpected public statement length");
        let words: Vec<_> = (0..4 * fields).map(|i| format!("p{i}")).collect();
        let raw: Vec<_> = (0..2 * fields).map(|i| format!("v{i}")).collect();
        let mut id = raw.iter().map(|s| Word(s.as_str())).collect::<Vec<_>>();
        if !air.record {
            id.push(Fixed(&[0; 64]));
        }
        let mut code = format!(
            "PUBLIC_LIMBS = {}\nPUBLIC_WORDS = {}\nPUBLIC_CELLS = {}\n{}",
            fields * 16,
            words.len(),
            raw.len(),
            include_str!("fs_challenger.py")
        );
        code.push_str(&frame(b"IMT-AGG-LEAF-V3", "fs_statement_id", &id, 0).0);
        for (name, parts) in [
            (
                "fs_initial",
                vec![Fixed(&initial), Word("t0"), Word("t1")]
                    .into_iter()
                    .chain(words.iter().map(|s| Word(s.as_str())))
                    .collect(),
            ),
            (
                "fs_ood",
                vec![
                    Word("a"),
                    Word("b"),
                    Word("q0"),
                    Word("q1"),
                    Word("r0"),
                    Word("r1"),
                ],
            ),
            (
                "fs_first_fold",
                vec![Word("a"), Word("b"), Fixed(&fri), Word("c0"), Word("c1")],
            ),
            (
                "fs_fold",
                vec![Word("a"), Word("b"), Word("c0"), Word("c1")],
            ),
            ("fs_refill", vec![Word("a"), Word("b")]),
        ] {
            code.push_str(&frame(TAG, name, &parts, 0).0);
        }
        let (opening, head) = frame(
            TAG,
            "fs_batch",
            &[Word("a"), Word("b"), Fixed(&pcs)],
            payload_len,
        );
        code.push_str(&opening);
        // Build the typed inputs independently of the verifier's sampled positions.
        let values: Vec<_> = opening_values(proof, air.width(), chunks)?
            .iter()
            .flatten()
            .flatten()
            .flatten()
            .flat_map(|v| ext_bytes(v, true))
            .collect();
        ensure!(values.len() == payload_len, "wrong opening payload");
        let mut padded = vec![0; head];
        padded.extend(values);
        padded.resize(padded.len().next_multiple_of(16), 0);
        ensure!(
            proof.opening_proof.1.final_poly.len() == 1,
            "wrong final polynomial"
        );
        let coefficient = ext_bytes(&proof.opening_proof.1.final_poly[0], true);
        let limbs: Vec<_> = public.iter().flat_map(air::public_root).collect();
        let base = |v: u64| E::new(v, 0);
        let hints = vec![
            (
                "imt_limbs".into(),
                vec![
                    limbs
                        .iter()
                        .map(|f| base(f.as_canonical_u32() as u64))
                        .collect(),
                ],
            ),
            (
                "public_montgomery".into(),
                vec![
                    limbs
                        .iter()
                        .map(|f| base(f.to_unique_u32() as u64))
                        .collect(),
                ],
            ),
            (
                "public_quotients".into(),
                vec![
                    limbs
                        .iter()
                        .map(|f| base((u64::from(f.as_canonical_u32()) << 32) / 2013265921))
                        .collect(),
                ],
            ),
            ("fs_openings".into(), vec![cells(&padded)]),
            ("fs_final".into(), vec![cells(&coefficient)]),
        ];
        let mut message = b"IMT-AGG-LEAF-V3".to_vec();
        message.extend(public.iter().flatten());
        message.resize(15 + 96, 0);
        let statement = keccak(&message);
        let mut seal = statement;
        for root in roots {
            seal = keccak(&[seal.as_slice(), root].concat());
        }
        let samples = audit.samples.lock().unwrap();
        ensure!(
            samples.len() == (3 + folds) * EXTENSION,
            "wrong number of verifier challenges"
        );
        let mut observe = |v: &[u8]| {
            seal = keccak(&[seal.as_slice(), v].concat());
        };
        for (i, ext) in samples.as_chunks::<EXTENSION>().0.iter().enumerate() {
            if i == 2 {
                observe(&keccak(&padded));
            }
            let bytes: Vec<_> = ext
                .iter()
                .flat_map(|v| v.as_canonical_u32().to_le_bytes())
                .collect();
            observe(&bytes);
        }
        observe(&coefficient);
        let mut query_code = String::new();
        for i in (0..count).step_by(8) {
            if i > 0 {
                query_code.push_str("    a, b = fs_refill(a,b)\n");
            }
            writeln!(
                query_code,
                "    fs_query_cell(b,queries * GEN ** {i},{})",
                4.min(count - i)
            )?;
            if count > i + 4 {
                writeln!(
                    query_code,
                    "    fs_query_cell(a,queries * GEN ** {},{})",
                    i + 4,
                    4.min(count - i - 4)
                )?;
            }
        }
        code.push_str(
            &include_str!("fs_schedule.py")
                .replace("FS_QUERIES", query_code.trim_end())
                .replace(
                    "RAW_ARGS",
                    &(0..raw.len())
                        .map(|i| format!("raw[{i}]"))
                        .collect::<Vec<_>>()
                        .join(","),
                )
                .replace(
                    "PUBLIC_ARGS",
                    &(0..words.len())
                        .map(|i| format!("public_words[{i}]"))
                        .collect::<Vec<_>>()
                        .join(","),
                ),
        );
        Ok(Self {
            code,
            hints,
            seal,
            statement,
            head,
        })
    }
}
