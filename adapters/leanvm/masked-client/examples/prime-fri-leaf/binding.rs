use super::{
    Challenge, Config, EXTENSION, SALT_FIELDS, fs, gate_page,
    trace_openings::{VerifierHashes, cells},
};
use anyhow::{Result, ensure};
use p3_baby_bear::BabyBear;
use p3_field::{BasedVectorSpace, PrimeField32};
use p3_uni_stark::Proof;
use recursive_imt_prover::binary::tree::Hash;
use std::fmt::Write;
use verifier::E;

pub const CHECKPOINT_TAG: &[u8; 16] = b"IMT-BB-QUERY-V01";
pub const BIND_TAG: &[u8; 16] = b"IMT-BB-INPUT-V01";

pub struct Binding {
    pub constants: String,
    pub source: String,
    pub end: String,
    pub start: String,
    pub bits: String,
    pub row: String,
    pub hints: Vec<(String, Vec<Vec<E>>)>,
    pub roots: [Hash; 2],
    width: usize,
    chunks: usize,
    depth: usize,
}
impl Binding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        proof: &Proof<Config>,
        audit: &VerifierHashes,
        width: usize,
        chunks: usize,
        depth: usize,
        public_fields: usize,
        air_inputs: &[Challenge],
        pcs_inputs: &[Challenge],
        head: usize,
    ) -> Result<Self> {
        let claims = fs::opening_values(proof, width, chunks)?;
        let mut bytes = Vec::new();
        for x in claims.iter().flatten().flatten().flatten() {
            let v: &[BabyBear] = x.as_basis_coefficients_slice();
            bytes.extend(v.iter().flat_map(|x| x.to_unique_u32().to_le_bytes()));
        }
        let claims = bytes.len() / 32;
        let w = width + EXTENSION;
        let per_query = depth + 16 + w + 16 * chunks + 1;
        let pub_limbs = public_fields * 16;
        ensure!(
            air_inputs.len() == 2 + pub_limbs + 2 * width + 8 * chunks,
            "invalid AIR input geometry"
        );
        ensure!(
            pcs_inputs.len() == 2 + claims + audit.indices.lock().unwrap().len() * per_query,
            "invalid PCS input geometry"
        );
        let sizes = [air_inputs.len(), pcs_inputs.len()];
        let ds = sizes.map(|x| x.next_power_of_two().ilog2() as usize);
        let mut copies = String::new();
        let mut next = 2 + pub_limbs;
        for (first, n) in [(16, width), (16 + w, width)]
            .into_iter()
            .chain((0..chunks).map(|i| (16 + 2 * w + 16 * i, 8)))
        {
            writeln!(
                copies,
                "    for j in mul_range(1,GEN ** {n}):\n        bind_value(air * GEN ** {} * j*j,aligned[GEN ** {} * j*j],aligned[GEN ** {} * j*j])",
                2 * next,
                2 * first,
                2 * first + 1
            )?;
            next += n;
        }
        let coefficients = audit.samples.lock().unwrap();
        let mut mont = Vec::new();
        for i in [0, 1, 1, 2] {
            for v in &coefficients[i * 8..i * 8 + 8] {
                mont.push(vec![
                    E::new(
                        (u64::from(v.as_canonical_u32()) << 32) / u64::from(BabyBear::ORDER_U32),
                        0,
                    ),
                    E::new(v.to_unique_u32().into(), 0),
                ]);
            }
        }
        let constants = format!(
            "OPEN_HEAD = {head}\nCLAIMS = {claims}\nBIND_VALUE_TAG = {}\nBIND_NODE_TAG = {}\nBIND_TAG = {}\n",
            u128::from_le_bytes(*b"IMT-BB-GATE-VL01"),
            u128::from_le_bytes(*b"IMT-BB-GATE-VN01"),
            u128::from_le_bytes(*BIND_TAG)
        );
        Ok(Self {
            constants,
            source: include_str!("binding.py").replace("AIR_OPENINGS", copies.trim_end()),
            start: format!(
                "    air = HeapBuf({})\n    pcs = HeapBuf({})\n    bind_inputs(air,pcs,context,challenges)",
                4 * (1 << ds[0]),
                4 * (1 << ds[1])
            ),
            bits: format!(
                "    for k in unroll(0,DEPTH):\n        bind_value(bound_row * GEN ** (2*k),{} * bits[k],0)",
                (1u64 << 32) % u64::from(BabyBear::ORDER_U32)
            ),
            row: format!("pcs * GEN ** {} * j ** {}", 2 * (2 + claims), 2 * per_query),
            end: format!(
                "    a0,a1 = bind_tree(air,{},{})\n    o0,o1 = bind_tree(pcs,{},{})\n    result = StackBuf(2)\n    keccak_cells([BIND_TAG,context[1],context[GEN],a,b,a0,a1,o0,o1],result)",
                sizes[0], ds[0], sizes[1], ds[1]
            ),
            hints: vec![
                ("typed_openings".into(), vec![cells(&bytes)]),
                ("challenge_montgomery".into(), mont),
            ],
            roots: [
                gate_page::input_root(air_inputs),
                gate_page::input_root(pcs_inputs),
            ],
            width,
            chunks,
            depth,
        })
    }
    pub fn reader(&self, tree: usize) -> Result<String> {
        if tree == 3 {
            let off = 2 * (self.depth + 16 + self.width + EXTENSION + 16 * self.chunks);
            return Ok(format!(
                "    picked = StackBuf(2)\n    for k in unroll(0,2):\n        v = row[1+k] + bits[0]*(row[1+k]+row[3+k])\n        w = row[5+k] + bits[0]*(row[5+k]+row[7+k])\n        picked[k] = v + bits[1]*(v+w)\n    bind_value(bound_row*GEN ** {off},picked[0],picked[1])\n"
            ));
        }
        let natural = [16, self.width + EXTENSION, 16 * self.chunks][tree];
        let base = self.depth + [0, 16, 16 + self.width + EXTENSION][tree];
        let physical = if tree == 2 {
            self.chunks * (16 + SALT_FIELDS)
        } else {
            natural
        };
        let mut s = String::new();
        // Each raw cell is decoded once, including straddling quotient-matrix salts.
        for group in 0..physical.div_ceil(4) {
            let valid = (0..4)
                .filter_map(|k| {
                    let i = 4 * group + k;
                    (i < physical && (tree != 2 || i % (16 + SALT_FIELDS) < 16)).then_some((
                        k,
                        if tree == 2 {
                            i / (16 + SALT_FIELDS) * 16 + i % (16 + SALT_FIELDS)
                        } else {
                            i
                        },
                    ))
                })
                .collect::<Vec<_>>();
            if valid.is_empty() {
                continue;
            }
            writeln!(
                s,
                "    v{group} = StackBuf(4)\n    bind_unpack(row[{}],v{group})",
                1 + group
            )?;
            for (k, i) in valid {
                writeln!(
                    s,
                    "    bind_value(bound_row * GEN ** {},v{group}[{k}],0)",
                    2 * (base + i)
                )?;
            }
        }
        Ok(s)
    }
}
