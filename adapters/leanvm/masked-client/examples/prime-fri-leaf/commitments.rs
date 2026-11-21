//! Authenticate all the prime-field STARK's Merkle commitments inside binary leanVM.
//! The checkpoint exposes a digest of the commitments and ordered full-domain indices.
use std::fmt::Write;

use anyhow::{Context, Result, ensure};
use p3_air::BaseAir;
use p3_baby_bear::BabyBear;
use p3_field::{BasedVectorSpace, PrimeField32};
use p3_uni_stark::{AirLayout, Proof, get_log_num_quotient_chunks};
use recursive_imt_prover::binary::tree::{Hash, keccak};
use verifier::E;

use super::{
    Config, EXTENSION, NODE_TAG, ROW_TAG, SALT_FIELDS,
    air::MembershipAir,
    trace_openings::{VerifierHashes, cells},
};

struct Tree {
    root: Hash,
    depth: usize,
    // Concatenated base-field row values, including each matrix's salts.
    width: usize,
}

fn trees(proof: &Proof<Config>, air: &MembershipAir, log_blowup: usize) -> Result<Vec<Tree>> {
    let depth = air.degree_bits() + log_blowup;
    let chunks = 2
        << get_log_num_quotient_chunks::<BabyBear, _>(
            air,
            AirLayout::from_air::<BabyBear>(air),
            air.height(),
            1,
        );
    let mut trees = vec![
        Tree {
            root: proof
                .commitments
                .random
                .as_ref()
                .context("missing masking commitment")?
                .roots()[0],
            depth,
            width: 2 * EXTENSION + SALT_FIELDS,
        },
        Tree {
            root: proof.commitments.trace.roots()[0],
            depth,
            width: air.width() + EXTENSION + SALT_FIELDS,
        },
        Tree {
            root: proof.commitments.quotient_chunks.roots()[0],
            depth,
            width: chunks * (2 * EXTENSION + SALT_FIELDS),
        },
    ];
    let fri = &proof.opening_proof.1;
    ensure!(
        fri.commit_phase_commits.len() == air.degree_bits().div_ceil(2),
        "unexpected number of folds"
    );
    let mut height = depth;
    for commit in &fri.commit_phase_commits {
        let log_arity = 2.min(height - log_blowup);
        height -= log_arity;
        trees.push(Tree {
            root: commit.roots()[0],
            depth: height,
            width: (EXTENSION << log_arity) + SALT_FIELDS,
        });
    }
    ensure!(height == log_blowup, "wrong final FRI height");
    Ok(trees)
}

pub fn prove(
    proof: &Proof<Config>,
    audit: &VerifierHashes,
    air: &MembershipAir,
    count: usize,
    public: &[Hash],
    options: &super::Options,
    export: Option<&std::path::Path>,
) -> Result<()> {
    let log_blowup = usize::from(options.log_blowup);
    let chunk = options.fri_rows_per_guest.map(usize::from);
    let (algebra, values) = super::algebra::out_of_domain(air, proof, audit, public)?;
    algebra.evaluate(&values)?;
    let (opening, inputs) = super::algebra::opening_reductions(air, proof, audit, log_blowup)?;
    opening.evaluate(&inputs)?;
    println!(
        "native_verifier_arithmetic air_gates={} opening_gates={}",
        algebra.gates.len(),
        opening.gates.len()
    );
    if let Some(part) = options.algebra_part {
        let (program, inputs) = match part {
            super::AlgebraPart::Air => (&algebra, &values),
            super::AlgebraPart::Openings => (&opening, &inputs),
        };
        super::gate_page::prove(
            program,
            inputs,
            options.algebra_page_size,
            options.algebra_page,
            None,
        )?;
    }
    let trees = trees(proof, air, log_blowup)?;
    let depth = air.degree_bits() + log_blowup;
    let queried = audit.indices.lock().unwrap().clone();
    ensure!(queried.len() == count, "unexpected query index transcript");
    let chunks = 2
        << get_log_num_quotient_chunks::<BabyBear, _>(
            air,
            AirLayout::from_air::<BabyBear>(air),
            air.height(),
            1,
        );
    let commitments = trees.iter().map(|t| t.root).collect::<Vec<_>>();
    let fs = super::fs::Transcript::build(
        proof,
        audit,
        air,
        log_blowup,
        count,
        chunks,
        public,
        &commitments,
    )?;
    let binding = options
        .bind_arithmetic
        .then(|| {
            super::binding::Binding::new(
                proof,
                audit,
                air.width(),
                chunks,
                depth,
                public.len(),
                &values,
                &inputs,
                fs.head,
            )
        })
        .transpose()?;
    if let (Some(dir), Some(b)) = (export, &binding) {
        let ap = super::gate_page::prove(
            &algebra,
            &values,
            options.algebra_page_size,
            None,
            Some((dir, "air")),
        )?;
        let op = super::gate_page::prove(
            &opening,
            &inputs,
            options.algebra_page_size,
            None,
            Some((dir, "open")),
        )?;
        super::export::shared(
            &dir.join("manifest.bin"),
            &[
                fs.statement,
                fs.seal,
                b.roots[0],
                b.roots[1],
                ap.wires,
                op.wires,
            ]
            .concat(),
        )?;
        let mut profile = Vec::from(b"IMTBBP01");
        for n in [count, ap.pages, op.pages] {
            profile.extend(u32::try_from(n)?.to_le_bytes());
        }
        profile.extend(ap.program);
        profile.extend(op.program);
        super::export::shared(&dir.parent().unwrap().join("profile.bin"), &profile)?;
    }
    let folds = chunk.map(|_| super::fold::Folds::new(depth, log_blowup));
    let mut extra = String::new();
    if let Some(f) = &folds {
        extra = f.source()?;
    }
    if let Some(b) = &binding {
        extra.push_str(&b.source);
    }
    let betas: Vec<_> = audit.samples.lock().unwrap()[3 * EXTENSION..]
        .iter()
        .map(|b| u64::from(b.as_canonical_u32()))
        .collect();
    let final_poly: &[BabyBear] = proof.opening_proof.1.final_poly[0].as_basis_coefficients_slice();
    let final_poly: Vec<_> = final_poly
        .iter()
        .map(|b| u64::from(b.to_unique_u32()))
        .collect();
    let mut readers = String::new();
    let mut checks = String::new();
    let mut roots = Vec::new();
    for (i, tree) in trees.iter().enumerate() {
        roots.extend(cells(&tree.root));
        let len = ROW_TAG.len() + 4 * tree.width;
        let words = len.div_ceil(16);
        let mut parameters = "";
        let mut argument = String::new();
        let mut unpack = String::new();
        let mut extra_checks = String::new();
        if let Some(b) = &binding
            && i <= 3
        {
            if i == 3 {
                parameters = "bound_row, bits: StackBuf(DEPTH)";
                argument = "bound_row,bits".into();
            } else {
                parameters = "bound_row";
                argument = "bound_row".into();
            }
            unpack = b.reader(i)?;
        }
        if let Some(f) = &folds
            && i >= 3
        {
            let r = i - 3;
            parameters = "captured";
            argument = format!("values_{r}");
            writeln!(
                checks,
                "    {argument} = HeapBuf({})",
                tree.width - SALT_FIELDS
            )?;
            unpack = f.reader(r);
            extra_checks = f.check(r)?;
        }
        writeln!(
            readers,
            "def read_row_{i}({parameters}):\n    row = StackBuf({words})\n    row[0] = ROW_TAG\n    hint_witness(row[1:{words}], \"row\")\n    digest = StackBuf(2)\n    keccak_cells(row, digest, len={len})\n{unpack}    return digest[0], digest[1]\n"
        )?;
        writeln!(
            checks,
            "    a, b = read_row_{i}({argument})\n    authenticate(a, b, roots[{}], roots[{}], bits, {})",
            2 * i,
            2 * i + 1,
            tree.depth
        )?;
        checks.push_str(&extra_checks);
    }
    let normal_end = "    result = StackBuf(2)\n    keccak_cells([CHECKPOINT_TAG,context[1],context[GEN],a,b,offset[0],ACTIVE],result)";
    let source = format!(
        "{}CHECKPOINT_TAG = {}\nMONTGOMERY_POWER = {}\nMODULUS_POWER = {}\nDEPTH = {depth}\nTREES = {}\nROOT_CELLS = {}\nQUERIES = {count}\nROW_TAG = {}\nNODE_TAG = {}\n{}",
        binding.as_ref().map(|b| b.constants.as_str()).unwrap_or(""),
        u128::from_le_bytes(*super::binding::CHECKPOINT_TAG),
        E::new(2, 0).pow(1u64 << 32).c0,
        E::new(2, 0).pow(u64::from(BabyBear::ORDER_U32)).c0,
        trees.len(),
        roots.len(),
        u128::from_le_bytes(*ROW_TAG),
        u128::from_le_bytes(*NODE_TAG),
        include_str!("commitments.py")
            .replace("FS_TRANSCRIPT", &format!("{}\n{extra}", fs.code))
            .replace("ROW_READERS", readers.trim_end())
            .replace("AUTHENTICATE_TREES", checks.trim_end())
            .replace(
                "BIND_BITS",
                binding.as_ref().map_or("", |b| b.bits.as_str())
            )
            .replace(
                "BIND_START",
                binding.as_ref().map_or("", |b| b.start.as_str())
            )
            .replace("BIND_ROW", binding.as_ref().map_or("1", |b| b.row.as_str()))
            .replace(
                "BIND_END",
                binding.as_ref().map_or(normal_end, |b| b.end.as_str())
            )
    );
    let chunk = chunk.unwrap_or(count);
    for (batch, indices) in queried.chunks(chunk).enumerate() {
        let seal = if let Some(b) = &binding {
            keccak(
                &[
                    super::binding::BIND_TAG.as_slice(),
                    &fs.statement,
                    &fs.seal,
                    &b.roots[0],
                    &b.roots[1],
                ]
                .concat(),
            )
        } else {
            let offset = E::new(2, 0).pow((batch * chunk) as u64);
            keccak(
                &[
                    super::binding::CHECKPOINT_TAG.as_slice(),
                    &fs.statement,
                    &fs.seal,
                    &u128::from(offset.c0).to_le_bytes(),
                    &(indices.len() as u128).to_le_bytes(),
                ]
                .concat(),
            )
        };
        let mut rows = Vec::new();
        let mut siblings = Vec::new();
        let mut reductions = Vec::new();
        for &index in indices {
            ensure!(index < 1 << depth, "out of domain query");
            let mut fri_rows = Vec::new();
            for (i, tree) in trees.iter().enumerate() {
                let (bytes, path) =
                    audit.opening(tree.root, index >> (depth - tree.depth), tree.depth)?;
                ensure!(bytes.len() == tree.width * 4, "unexpected salted row width");
                rows.push(cells(&bytes));
                siblings.extend(path.iter().map(|s| cells(s)));
                if i >= 3 {
                    fri_rows.push(bytes);
                }
            }
            if let Some(f) = &folds {
                f.apply(index, &fri_rows, &betas, &final_poly, &mut reductions)?;
            }
        }
        let mut inputs = fs.hints.clone();
        if let Some(b) = &binding {
            inputs.extend(b.hints.clone());
        }
        inputs.extend([
            ("roots".to_string(), vec![roots.clone()]),
            ("row".into(), rows),
            ("sibling".into(), siblings),
            (
                "offset".into(),
                vec![vec![E::new(2, 0).pow((batch * chunk) as u64)]],
            ),
        ]);
        if folds.is_some() {
            inputs.push(("bb_reduction".into(), reductions));
        }
        let first_fri_sibling = trees[..3].iter().map(|t| t.depth).sum();
        let mut mutations = (0..trees.len())
            .map(|i| ("row", i, 0))
            .chain([
                ("roots", 0, 0),
                ("imt_limbs", 0, 0),
                ("public_montgomery", 0, 0),
                ("fs_openings", 0, 32),
                ("fs_final", 0, 0),
                ("sibling", first_fri_sibling, 0),
            ])
            .collect::<Vec<_>>();
        if binding.is_some() {
            mutations.push(("typed_openings", 0, 0));
            mutations.push(("challenge_montgomery", 0, 1));
        }
        if folds.is_some() {
            mutations.push(("bb_reduction", 0, 1));
        }
        if batch > 0 {
            mutations.clear();
        }
        let compiled_source = format!("ACTIVE = {}\n{source}", indices.len());
        if let Some(dir) = export {
            super::export::task(
                dir,
                if binding.is_some() { "bind" } else { "fold" },
                batch,
                &compiled_source,
                &inputs,
            )?;
            continue;
        }
        let measured = super::guest::measure(
            &compiled_source,
            &inputs,
            seal,
            &mutations,
            [E::new(0, 0), E::new(1, 0)],
        )?;
        println!(
            "leanvm_commitment_trees={} authenticated_paths={} {measured}",
            trees.len(),
            indices.len() * trees.len()
        );
    }
    Ok(())
}
