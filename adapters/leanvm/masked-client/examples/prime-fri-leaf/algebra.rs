//! A straight-line description of the prime-field verifier arithmetic. Its
//! topology is fixed by the trusted AIR and FRI profile. Witness values only
//! fill input slots. The native reference evaluates the same gate list that
//! can be checked in pieces in the binary guest.
use anyhow::{Context, Result, bail, ensure};
use p3_air::{
    BaseAir,
    symbolic::{BaseEntry, BaseLeaf, SymbolicExpr, SymbolicExpression, get_symbolic_constraints},
};
use p3_baby_bear::BabyBear as F;
use p3_commit::PolynomialSpace;
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::{
    BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField,
    coset::TwoAdicMultiplicativeCoset,
};
use p3_uni_stark::{AirLayout, Proof, get_log_num_quotient_chunks};
use recursive_imt_prover::binary::tree::Hash;
use std::collections::HashMap;

use super::{
    Challenge as X, Config, EXTENSION, MembershipAir, air, trace_openings::VerifierHashes,
};

pub type Wire = usize;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Gate {
    Input(usize),
    Constant([u32; 8]),
    Add(Wire, Wire),
    Sub(Wire, Wire),
    Mul(Wire, Wire),
    Inv(Wire),
    Equal(Wire, Wire),
}
pub struct Program {
    pub gates: Vec<Gate>,
    lookup: HashMap<Gate, Wire>,
    n_inputs: usize,
}
impl Program {
    pub fn new() -> Self {
        Self {
            gates: Vec::new(),
            lookup: HashMap::new(),
            n_inputs: 0,
        }
    }
    fn gate(&mut self, g: Gate) -> Wire {
        let i = self.gates.len();
        *self.lookup.entry(g).or_insert_with(|| {
            self.gates.push(g);
            i
        })
    }
    pub fn input(&mut self) -> Wire {
        let k = self.n_inputs;
        self.n_inputs += 1;
        self.gate(Gate::Input(k))
    }
    fn constant(&mut self, x: X) -> Wire {
        let c: &[F] = x.as_basis_coefficients_slice();
        self.gate(Gate::Constant(std::array::from_fn(|j| {
            c[j].as_canonical_u32()
        })))
    }
    fn f(&mut self, x: F) -> Wire {
        self.constant(x.into())
    }
    fn add(&mut self, a: Wire, b: Wire) -> Wire {
        if self.gates[a] == Gate::Constant([0; 8]) {
            return b;
        }
        if self.gates[b] == Gate::Constant([0; 8]) {
            return a;
        }
        self.gate(Gate::Add(a.min(b), a.max(b)))
    }
    fn sub(&mut self, a: Wire, b: Wire) -> Wire {
        if a == b {
            return self.f(F::ZERO);
        }
        if self.gates[b] == Gate::Constant([0; 8]) {
            return a;
        }
        self.gate(Gate::Sub(a, b))
    }
    fn mul(&mut self, a: Wire, b: Wire) -> Wire {
        let one = Gate::Constant([1, 0, 0, 0, 0, 0, 0, 0]);
        if self.gates[a] == one || self.gates[b] == Gate::Constant([0; 8]) {
            return b;
        }
        if self.gates[b] == one || self.gates[a] == Gate::Constant([0; 8]) {
            return a;
        }
        self.gate(Gate::Mul(a.min(b), a.max(b)))
    }
    fn inv(&mut self, a: Wire) -> Wire {
        self.gate(Gate::Inv(a))
    }
    fn equal(&mut self, a: Wire, b: Wire) {
        self.gate(Gate::Equal(a, b));
    }
    fn square_n(&mut self, mut x: Wire, n: usize) -> Wire {
        for _ in 0..n {
            x = self.mul(x, x);
        }
        x
    }
    fn horner(&mut self, x: Wire, coeff: &[Wire]) -> Wire {
        let mut v = *coeff.last().unwrap();
        for &c in coeff[..coeff.len() - 1].iter().rev() {
            let s = self.mul(x, v);
            v = self.add(s, c);
        }
        v
    }
    fn periodic(&mut self, z: Wire, n: usize, col: &[F]) -> Wire {
        let x = self.square_n(z, n.ilog2() as usize - col.len().ilog2() as usize);
        // Sparse indicators use Lagrange evaluation. All denominators are
        // nonzero once z has been checked outside the original trace domain.
        let nnz = col.iter().filter(|&&v| v != F::ZERO).count();
        if nnz <= 64 {
            let one = self.f(F::ONE);
            let xp = self.square_n(x, col.len().ilog2() as usize);
            let van = self.sub(xp, one);
            let inv_n = F::from_usize(col.len()).inverse();
            let mut acc = self.f(F::ZERO);
            let g = F::two_adic_generator(col.len().ilog2() as usize);
            for (i, &v) in col.iter().enumerate().filter(|(_, v)| **v != F::ZERO) {
                let w = g.exp_u64(i as u64);
                let w_id = self.f(w);
                let den = self.sub(x, w_id);
                let recip = self.inv(den);
                let weight = self.f(v * w * inv_n);
                let term = self.mul(recip, weight);
                acc = self.add(acc, term);
            }
            return self.mul(acc, van);
        }
        // Evaluate blocks with scalar coefficients. All columns of a given
        // period share the baby and giant powers.
        let coeff = Radix2DitParallel::default().idft(col.to_vec());
        let len = 1 << ((col.len().ilog2() as usize).div_ceil(2));
        let mut small = vec![self.f(F::ONE)];
        for i in 1..len {
            small.push(self.mul(small[i - 1], x));
        }
        let giant = self.square_n(x, len.ilog2() as usize);
        let mut blocks = Vec::new();
        for c in coeff.chunks(len) {
            let mut value = self.f(F::ZERO);
            for (&v, &w) in c.iter().zip(&small).filter(|(v, _)| **v != F::ZERO) {
                let scale = self.f(v);
                let t = self.mul(w, scale);
                value = self.add(value, t);
            }
            blocks.push(value);
        }
        self.horner(giant, &blocks)
    }

    fn expr(&mut self, e: &SymbolicExpression<F>, v: &AirValues) -> Result<Wire> {
        Ok(match e {
            SymbolicExpr::Leaf(l) => match l {
                BaseLeaf::Variable(b) => match b.entry {
                    BaseEntry::Main { offset } if offset < 2 => v.trace[offset][b.index],
                    BaseEntry::Periodic => v.periodic[b.index],
                    BaseEntry::Public => v.public[b.index],
                    _ => bail!("unsupported AIR opening offset"),
                },
                BaseLeaf::IsFirstRow => v.first,
                BaseLeaf::IsLastRow => v.last,
                BaseLeaf::IsTransition => v.transition,
                BaseLeaf::Constant(x) => self.f(*x),
            },
            SymbolicExpr::Add { x, y, .. } => {
                let a = self.expr(x, v)?;
                let b = self.expr(y, v)?;
                self.add(a, b)
            }
            SymbolicExpr::Sub { x, y, .. } => {
                let a = self.expr(x, v)?;
                let b = self.expr(y, v)?;
                self.sub(a, b)
            }
            SymbolicExpr::Mul { x, y, .. } => {
                let a = self.expr(x, v)?;
                let b = self.expr(y, v)?;
                self.mul(a, b)
            }
            SymbolicExpr::Neg { x, .. } => {
                let a = self.expr(x, v)?;
                let zero = self.f(F::ZERO);
                self.sub(zero, a)
            }
        })
    }
    pub fn evaluate(&self, inputs: &[X]) -> Result<Vec<X>> {
        ensure!(inputs.len() == self.n_inputs, "wrong verifier input count");
        let mut v = Vec::<X>::with_capacity(self.gates.len());
        for (i, g) in self.gates.iter().enumerate() {
            let x = match *g {
                Gate::Input(k) => inputs[k],
                Gate::Constant(c) => X::from_basis_coefficients_fn(|i| F::from_u32(c[i])),
                Gate::Add(a, b) => v[a] + v[b],
                Gate::Sub(a, b) => v[a] - v[b],
                Gate::Mul(a, b) => v[a] * v[b],
                Gate::Inv(a) => v[a].try_inverse().context("verifier denominator is zero")?,
                Gate::Equal(a, b) => {
                    ensure!(v[a] == v[b], "verifier equation failed at gate {i}");
                    X::ZERO
                }
            };
            v.push(x);
        }
        Ok(v)
    }
}
struct AirValues {
    trace: [Vec<Wire>; 2],
    public: Vec<Wire>,
    periodic: Vec<Wire>,
    first: Wire,
    last: Wire,
    transition: Wire,
}

fn bind<I: IntoIterator<Item = X>>(p: &mut Program, advice: &mut Vec<X>, inputs: I) -> Vec<Wire> {
    inputs
        .into_iter()
        .map(|x| {
            advice.push(x);
            p.input()
        })
        .collect()
}

pub fn out_of_domain(
    air: &MembershipAir,
    proof: &Proof<Config>,
    audit: &VerifierHashes,
    public: &[Hash],
) -> Result<(Program, Vec<X>)> {
    let mut p = Program::new();
    let mut advice = Vec::new();
    let samples = audit.samples.lock().unwrap();
    let rounds = bind(
        &mut p,
        &mut advice,
        samples
            .as_chunks::<8>()
            .0
            .iter()
            .take(2)
            .map(|x| X::from_basis_coefficients_slice(x).unwrap()),
    );
    let alpha = rounds[0];
    let z = rounds[1];
    drop(samples);
    let pubs = bind(
        &mut p,
        &mut advice,
        public.iter().flat_map(air::public_root).map(X::from),
    );
    let o = &proof.opened_values;
    let trace = [
        bind(&mut p, &mut advice, o.trace_local.iter().copied()),
        bind(
            &mut p,
            &mut advice,
            o.trace_next
                .as_ref()
                .context("missing next row")?
                .iter()
                .copied(),
        ),
    ];
    let chunks: Vec<_> = o
        .quotient_chunks
        .iter()
        .map(|q| bind(&mut p, &mut advice, q.iter().copied()))
        .collect();
    let n = air.height();
    let log_n = n.ilog2() as usize;
    let layout = AirLayout::from_air::<F>(air);
    let chunk_log = get_log_num_quotient_chunks::<F, _>(air, layout, n, 1);
    ensure!(
        chunks.len() == 2 << chunk_log && chunks.iter().all(|c| c.len() == EXTENSION),
        "invalid quotient geometry"
    );
    let committed = TwoAdicMultiplicativeCoset::new(F::ONE, log_n + 1).unwrap();
    let domains = committed
        .create_disjoint_domain((2 * n) << chunk_log)
        .split_domains(chunks.len());
    let zero = p.f(F::ZERO);
    let one = p.f(F::ONE);
    let zn = p.square_n(z, log_n);
    let vanish = p.sub(zn, one);
    // Reject z in the trace domain even if both sides of the quotient identity vanish.
    p.inv(vanish);
    let last_row = p.f(F::two_adic_generator(log_n).inverse());
    let transition = p.sub(z, last_row);
    let first_d = p.sub(z, one);
    let fd = p.inv(first_d);
    let ld = p.inv(transition);
    let first = p.mul(vanish, fd);
    let last = p.mul(vanish, ld);
    let periodic = air
        .periodic_columns()
        .iter()
        .map(|col| p.periodic(z, n, col))
        .collect();
    let values = AirValues {
        trace,
        public: pubs,
        periodic,
        first,
        last,
        transition,
    };
    let mut acc = zero;
    for e in get_symbolic_constraints(air, layout) {
        let c = p.expr(&e, &values)?;
        let t = p.mul(acc, alpha);
        acc = p.add(t, c);
    }
    let mut total = zero;
    for (i, (chunk, dom)) in chunks.iter().zip(&domains).enumerate() {
        let mut weight = one;
        for (j, other) in domains.iter().enumerate().filter(|(j, _)| *j != i) {
            let _ = j;
            let ninv = p.f(other.shift_inverse().exp_power_of_2(log_n));
            let v = p.mul(zn, ninv);
            let numerator = p.sub(v, one);
            let winv = p.f(other.vanishing_poly_at_point(dom.first_point()).inverse());
            let factor = p.mul(numerator, winv);
            weight = p.mul(weight, factor);
        }
        let mut chunk_value = zero;
        for (j, &w) in chunk.iter().enumerate() {
            let base = p.constant(<X as BasedVectorSpace<F>>::ith_basis_element(j).unwrap());
            let v = p.mul(w, base);
            chunk_value = p.add(chunk_value, v);
        }
        let term = p.mul(weight, chunk_value);
        total = p.add(total, term);
    }
    let scaled = p.mul(total, vanish);
    p.equal(scaled, acc);
    Ok((p, advice))
}

/// Bind the three same-height opening batches to the entry value of each FRI
/// ladder. All points except the trace's second opening use zeta. The latter
/// uses zeta times the generator of the unmasked trace domain.
pub fn opening_reductions(
    air: &MembershipAir,
    proof: &Proof<Config>,
    audit: &VerifierHashes,
    blowup: usize,
) -> Result<(Program, Vec<X>)> {
    let mut p = Program::new();
    let mut advice = Vec::new();
    let samples = audit.samples.lock().unwrap();
    let cs = bind(
        &mut p,
        &mut advice,
        samples
            .as_chunks::<8>()
            .0
            .iter()
            .skip(1)
            .take(2)
            .map(|v| X::from_basis_coefficients_slice(v).unwrap()),
    );
    let z = cs[0];
    let alpha = cs[1];
    drop(samples);
    let dims = 2
        << get_log_num_quotient_chunks::<F, _>(air, AirLayout::from_air::<F>(air), air.height(), 1);
    let claimed = super::fs::opening_values(proof, air.width(), dims)?;
    let rounds: Vec<Vec<Vec<Vec<Wire>>>> = claimed
        .iter()
        .map(|r| {
            r.iter()
                .map(|m| {
                    m.iter()
                        .map(|point| bind(&mut p, &mut advice, point.iter().copied()))
                        .collect()
                })
                .collect()
        })
        .collect();
    let depth = air.degree_bits() + blowup;
    let step = F::two_adic_generator(air.height().ilog2() as usize);
    let step = p.f(step);
    let next = p.mul(z, step);
    let zero = p.f(F::ZERO);
    let one = p.f(F::ONE);
    let mut powers = vec![one];
    let mut az = [zero; 2];
    let mut batches = Vec::new();
    for (r, round) in rounds.iter().enumerate() {
        for (m, matrix) in round.iter().enumerate() {
            for (j, point) in matrix.iter().enumerate() {
                let start = powers.len() - 1;
                for &w in point {
                    let power = *powers.last().unwrap();
                    let t = p.mul(power, w);
                    az[j] = p.add(az[j], t);
                    powers.push(p.mul(power, alpha));
                }
                batches.push((r, m, j, start, point.len()));
            }
        }
    }
    let inds = audit.indices.lock().unwrap();
    let rounds = &proof.opening_proof.1;
    let arity = 4;
    let cap = rounds.commit_phase_commits[0].roots()[0];
    let inv_r = F::from_u64(1 << 32).inverse();
    let g = F::two_adic_generator(depth);
    for (q, &index) in inds.iter().enumerate() {
        let bs = bind(
            &mut p,
            &mut advice,
            (0..depth).map(|k| X::from(F::from_bool(index >> k & 1 != 0))),
        );
        let mut x = p.f(F::GENERATOR);
        for (k, b) in bs.into_iter().enumerate() {
            let bb = p.mul(b, b);
            p.equal(bb, b);
            let step = p.f(g.exp_power_of_2(depth - 1 - k) - F::ONE);
            let v = p.mul(step, b);
            let scale = p.add(one, v);
            x = p.mul(x, scale);
        }
        let mut at_x = [zero; 2];
        let mut trace_sum = None;
        for &(r, m, j, start, width) in &batches {
            let row = &rounds.input_openings[r].opened_values[q][m];
            ensure!(
                row.len() == width,
                "authenticated input opening width mismatch"
            );
            if j == 1 {
                ensure!(r == 1 && m == 0, "unexpected second point");
                at_x[1] = p.mul(
                    trace_sum.context("trace local opening missing")?,
                    powers[width],
                );
                continue;
            }
            let wires = bind(&mut p, &mut advice, row.iter().copied().map(X::from));
            let mut sum = zero;
            for (&w, &a) in wires.iter().zip(&powers[start..start + width]) {
                let t = p.mul(a, w);
                sum = p.add(sum, t);
            }
            if r == 1 {
                trace_sum = Some(sum);
            }
            at_x[0] = p.add(at_x[0], sum);
        }
        let mut reduced = zero;
        for (j, zj) in [z, next].into_iter().enumerate() {
            let den = p.sub(zj, x);
            let inv = p.inv(den);
            let num = p.sub(az[j], at_x[j]);
            let ratio = p.mul(num, inv);
            reduced = p.add(reduced, ratio);
        }
        let (row, _) = audit.opening(cap, index >> 2, depth - 2)?;
        let raw = super::fold::raw(&row, 8 * arity)?;
        let start = 8 * (index % arity);
        let expected = X::from_basis_coefficients_fn(|i| F::from_u64(raw[start + i]) * inv_r);
        let folded = bind(&mut p, &mut advice, [expected])[0];
        p.equal(reduced, folded);
    }
    Ok((p, advice))
}
