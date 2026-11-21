//! Authenticated pages of the fixed verifier circuit. The private hints are
//! exclusively values computed from a shareable client proof. The public page
//! statement binds both evaluation commitments, the program and its page index.
use super::{
    Challenge as X,
    algebra::{Gate, Program},
    guest,
    trace_openings::cells,
};
use anyhow::{Result, ensure};
use p3_baby_bear::BabyBear as F;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use recursive_imt_prover::binary::tree::{Hash, keccak};
use std::{collections::HashMap, fmt::Write};
use verifier::E;

const PAGE_TAG: &[u8; 16] = b"IMT-BB-GATE-PG01";
const VALUE_TAG: &[u8; 16] = b"IMT-BB-GATE-VL01";
const VALUE_NODE: &[u8; 16] = b"IMT-BB-GATE-VN01";
const PROGRAM_NODE: &[u8; 16] = b"IMT-BB-GATE-PN01";
const STATEMENT_TAG: &[u8; 16] = b"IMT-BB-GATE-ST01";
const ONE: E = E::new(1, 0);
const GEN: E = E::new(2, 0);
const ZERO: E = E::new(0, 0);
const P: u128 = 2_013_265_921;
fn pow128(mut base: E, mut n: u128) -> E {
    let mut out = ONE;
    while n != 0 {
        if n & 1 != 0 {
            out *= base;
        }
        base = base.square();
        n >>= 1;
    }
    out
}
fn generator() -> E {
    // Complete prime factorization of the multiplicative-group order.
    const FACTORS: [u128; 9] = [3, 5, 17, 257, 641, 65537, 274177, 6700417, 67280421310721];
    assert_eq!(FACTORS.iter().product::<u128>(), u128::MAX);
    (1..)
        .map(|c| E::new(c, 1))
        .find(|&g| FACTORS.iter().all(|&p| pow128(g, u128::MAX / p) != ONE))
        .unwrap()
}

fn integer(e: E) -> u128 {
    u128::from(e.c0) | (u128::from(e.c1) << 64)
}
fn base(i: usize) -> E {
    E::new(i as u64, 0)
}
fn addr(i: usize) -> E {
    GEN.pow(i as u64)
}
fn words(data: &[E]) -> Vec<u8> {
    data.iter()
        .flat_map(|&e| integer(e).to_le_bytes())
        .collect()
}
fn pair(h: Hash) -> [E; 2] {
    cells(&h).try_into().unwrap()
}
fn cell(tag: &[u8; 16]) -> E {
    cells(tag)[0]
}
fn field_bytes(v: X) -> Hash {
    let coeff: &[F] = v.as_basis_coefficients_slice();
    let mut b = [0; 32];
    for (w, f) in b.as_chunks_mut::<4>().0.iter_mut().zip(coeff) {
        *w = f.to_unique_u32().to_le_bytes();
    }
    b
}
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Reference {
    input: bool,
    index: usize,
}
struct Page {
    references: Vec<Reference>,
    ops: Vec<[E; 6]>,
    digest: Hash,
}
impl Page {
    fn new(gates: &[Gate], start: usize, width: usize) -> Self {
        let mut indices = HashMap::new();
        let mut references = Vec::new();
        let mut reference = |input: bool, index: usize| {
            let r = Reference { input, index };
            let i = indices.entry(r).or_insert_with(|| {
                references.push(r);
                references.len() - 1
            });
            addr(*i)
        };
        let mut ops = Vec::new();
        for i in 0..width {
            let out = reference(false, start + i);
            let mut op = [ZERO, out, out, out, ZERO, ZERO];
            match gates
                .get(start + i)
                .copied()
                .unwrap_or(Gate::Constant([0; 8]))
            {
                Gate::Input(k) => op[1] = reference(true, k),
                Gate::Constant(c) => {
                    op[0] = base(1);
                    let v = X::from_basis_coefficients_fn(|j| F::from_u32(c[j]));
                    op[4..6].copy_from_slice(&pair(field_bytes(v)));
                }
                Gate::Add(a, b) | Gate::Sub(a, b) | Gate::Mul(a, b) | Gate::Equal(a, b) => {
                    op[0] = base(match gates[start + i] {
                        Gate::Add(..) => 2,
                        Gate::Sub(..) => 3,
                        Gate::Mul(..) => 4,
                        _ => 6,
                    });
                    op[1] = reference(false, a);
                    op[2] = reference(false, b);
                }
                Gate::Inv(a) => {
                    op[0] = base(5);
                    op[1] = reference(false, a);
                }
            }
            ops.push(op);
        }
        let mut chain = [cell(PAGE_TAG), addr(references.len())];
        for r in &references {
            chain = pair(keccak(&words(&[
                chain[0],
                chain[1],
                base(r.input as usize),
                addr(r.index),
            ])));
        }
        for op in &ops {
            chain = pair(keccak(&words(&[chain.as_slice(), op.as_slice()].concat())));
        }
        Self {
            references,
            ops,
            digest: words(&chain).try_into().unwrap(),
        }
    }
}
struct Tree {
    levels: Vec<Vec<Hash>>,
}
impl Tree {
    fn new(mut leaves: Vec<Hash>, tag: &[u8; 16]) -> Self {
        leaves.resize(leaves.len().next_power_of_two(), [0; 32]);
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let next = levels
                .last()
                .unwrap()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[a, b]| keccak(&[tag.as_slice(), a, b].concat()))
                .collect();
            levels.push(next);
        }
        Self { levels }
    }
    fn root(&self) -> Hash {
        self.levels.last().unwrap()[0]
    }
    fn path(&self, mut i: usize) -> Vec<Vec<E>> {
        self.levels[..self.levels.len() - 1]
            .iter()
            .map(|level| {
                let h = level[i ^ 1];
                i >>= 1;
                cells(&h)
            })
            .collect()
    }
}
fn val_tree(wires: &[X]) -> Tree {
    Tree::new(
        wires
            .iter()
            .map(|&v| keccak(&[VALUE_TAG.as_slice(), &field_bytes(v)].concat()))
            .collect(),
        VALUE_NODE,
    )
}
fn quotient(a: X, b: X, inverse: bool) -> Vec<Vec<E>> {
    let result = a * b;
    let result: &[F] = result.as_basis_coefficients_slice();
    let a: &[F] = a.as_basis_coefficients_slice();
    let b: &[F] = b.as_basis_coefficients_slice();
    let n = if a[1..].iter().chain(&b[1..]).all(|x| *x == F::ZERO) {
        1
    } else {
        8
    };
    (0..n)
        .map(|k| {
            let n: u128 = (0..8)
                .map(|j| {
                    u128::from(a[j].to_unique_u32())
                        * u128::from(b[(k + 8 - j) % 8].to_unique_u32())
                        * if j > k { 11 } else { 1 }
                })
                .sum();
            let target = if inverse {
                if k == 0 { (1u128 << 64) % P } else { 0 }
            } else {
                u128::from(result[k].to_unique_u32()) << 32
            };
            let n = n + (P << 32) - target;
            debug_assert_eq!(n % P, 0);
            vec![E::new((n / P) as u64, 0)]
        })
        .collect()
}

pub struct PageInfo {
    pub program: Hash,
    pub wires: Hash,
    pub pages: usize,
}
pub fn prove(
    program: &Program,
    inputs: &[X],
    width: usize,
    only: Option<usize>,
    export: Option<(&std::path::Path, &str)>,
) -> Result<PageInfo> {
    ensure!(
        width.is_power_of_two() && width <= 1024,
        "gate page size must be a power of two in 1..=1024"
    );
    let mut wires = program.evaluate(inputs)?;
    let pages = (0..wires.len())
        .step_by(width)
        .map(|i| Page::new(&program.gates, i, width))
        .collect::<Vec<_>>();
    wires.resize(pages.len() * width, X::ZERO);
    ensure!(
        only.is_none_or(|n| n < pages.len()),
        "requested page is outside this verifier program"
    );
    let program_tree = Tree::new(pages.iter().map(|p| p.digest).collect(), PROGRAM_NODE);
    let wire_tree = val_tree(&wires);
    let input_tree = val_tree(inputs);
    let g = generator();
    let [p0, p1] = pair(program_tree.root());
    let helpers = include_str!("fs_challenger.py")
        .split("def fs_public")
        .next()
        .unwrap();
    let mut tables = String::new();
    for i in 0..256 {
        writeln!(tables, "    tabs[GEN ** {i}] = {i}")?;
    }
    for k in 0..7 {
        let scale = pow128(g, 1u128 << (8 * k));
        writeln!(
            tables,
            "    powers_{k} = gp_table_group(tabs,{},{})",
            1280 + 512 * k,
            integer(scale)
        )?;
        if k < 4 {
            writeln!(
                tables,
                "    for j in mul_range(1,GEN ** 256):\n        tabs[GEN ** {} * j] = powers_{k}[j]",
                256 + 256 * k
            )?;
            writeln!(
                tables,
                "    unused_{k} = gp_table_group(tabs,{},{})",
                4864 + 512 * k,
                integer(pow128(scale, 0x01010101))
            )?;
        }
    }
    let source = format!(
        "WIDE_GENERATOR = {}\nWIDE_R2 = {}\nWIDE_BIAS = {}\nWIDE_MODULUS = {}\nPROGRAM0 = {}\nPROGRAM1 = {}\nPAGE = {width}\nMAX_REFS = {}\nPAGE_DEPTH = {}\nVALUE_DEPTH = {}\nINPUT_DEPTH = {}\nPAGE_TAG = {}\nVALUE_TAG = {}\nVALUE_NODE = {}\nPROGRAM_NODE = {}\nSTATEMENT_TAG = {}\n{}",
        integer(g),
        integer(pow128(g, (1u128 << 64) % P)),
        integer(pow128(g, P << 32)),
        integer(g.pow(P as u64)),
        integer(p0),
        integer(p1),
        3 * width,
        program_tree.levels.len() - 1,
        wire_tree.levels.len() - 1,
        input_tree.levels.len() - 1,
        integer(cell(PAGE_TAG)),
        integer(cell(VALUE_TAG)),
        integer(cell(VALUE_NODE)),
        integer(cell(PROGRAM_NODE)),
        integer(cell(STATEMENT_TAG)),
        include_str!("gate_page.py")
            .replace("FIELD_HELPERS", helpers)
            .replace("TABLE_CONTENTS", tables.trim_end())
    );
    for (i, page) in pages
        .iter()
        .enumerate()
        .filter(|(i, _)| only.is_none_or(|k| k == *i))
    {
        let mut header = cells(&wire_tree.root());
        header.extend(cells(&input_tree.root()));
        header.extend([addr(i), addr(page.references.len())]);
        let mut refs = Vec::new();
        let mut flags = Vec::new();
        let mut digits = Vec::new();
        let mut vals = Vec::new();
        let mut siblings = Vec::new();
        for r in &page.references {
            refs.push(vec![base(r.input as usize), addr(r.index)]);
            let (tree, v) = if r.input {
                (&input_tree, inputs[r.index])
            } else {
                (&wire_tree, wires[r.index])
            };
            let cs: &[F] = v.as_basis_coefficients_slice();
            let base_only = cs[1..].iter().all(|x| *x == F::ZERO);
            flags.push(vec![base(usize::from(base_only))]);
            for c in &cs[..if base_only { 1 } else { 8 }] {
                digits.push(
                    c.to_unique_u32()
                        .to_le_bytes()
                        .map(|b| addr(b.into()))
                        .to_vec(),
                );
            }
            vals.push(cells(&field_bytes(v)));
            siblings.extend(tree.path(r.index));
        }
        siblings.extend(program_tree.path(i));
        let mut qs = Vec::new();
        for (j, op) in program.gates.iter().enumerate().skip(i * width).take(width) {
            match *op {
                Gate::Mul(a, b) => qs.extend(quotient(wires[a], wires[b], false)),
                Gate::Inv(a) => qs.extend(quotient(wires[a], wires[j], true)),
                _ => {}
            }
        }
        let seal = keccak(
            &[
                STATEMENT_TAG.as_slice(),
                &program_tree.root(),
                &words(&header[..5]),
            ]
            .concat(),
        );
        let mut mutations = vec![("gate", 0, 0), ("gate_value", 0, 0), ("gate_sibling", 0, 0)];
        if !qs.is_empty() {
            mutations.push(("gate_quotient", 0, 0));
        }
        let hints = vec![
            ("gate".into(), page.ops.iter().map(|x| x.to_vec()).collect()),
            ("gate_header".into(), vec![header]),
            ("gate_base".into(), flags),
            ("gate_bytes".into(), digits),
            ("gate_reference".into(), refs),
            ("gate_value".into(), vals),
            ("gate_sibling".into(), siblings),
            ("gate_quotient".into(), qs),
        ];
        if let Some((dir, kind)) = export {
            super::export::task(dir, kind, i, &source, &hints)?;
            continue;
        }
        let measured = guest::measure(&source, &hints, seal, &mutations, [ZERO, ONE])?;
        println!(
            "leanvm_algebra_page={i}/{} gates={width} {measured}",
            pages.len()
        );
    }
    Ok(PageInfo {
        program: program_tree.root(),
        wires: wire_tree.root(),
        pages: pages.len(),
    })
}

pub fn input_root(inputs: &[X]) -> Hash {
    val_tree(inputs).root()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exponent_checks_have_unique_integer_representatives() {
        // The FRI guest uses GEN for integer products of up to four residues.
        let base_order = u64::MAX;
        for factor in [3, 5, 17, 257, 641, 65_537, 6_700_417] {
            assert_ne!(GEN.pow(base_order / factor), ONE);
        }
        assert_eq!(GEN.pow(base_order), ONE);
        let residue = P - 1;
        assert!(4 * residue.pow(2) < u128::from(base_order));
        let largest_fri_quotient = (1u128 << 33) - 1;
        assert!(largest_fri_quotient * P + residue < u128::from(base_order));
        assert!(4 * residue.pow(2) / P <= largest_fri_quotient);

        // At coordinate zero the octic product has one unscaled and seven
        // eleven-scaled terms. All other coordinates have fewer scaled terms.
        let maximum = (1 + 7 * 11) * residue.pow(2) + (P << 32);
        let quotient_bound = 1u128 << 38;
        assert!(maximum / P < quotient_bound);
        let largest_rhs = (quotient_bound - 1) * P + (residue << 32);
        assert!(maximum < u128::MAX && largest_rhs < u128::MAX);
        assert_eq!(pow128(generator(), u128::MAX), ONE);
    }
}
