//! Compile the fixed radix-2/4 interpolation formulas to leanISA and use the
//! same straight-line operations to supply untrusted integer-division advice.
use anyhow::{Result, ensure};
use p3_baby_bear::BabyBear;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use std::fmt::Write;
use verifier::E;

const P: u64 = BabyBear::ORDER_U32 as u64;
type Wire = usize;
type Ext = [Wire; 8];

enum Op {
    Input(usize),
    Constant(u64),
    Add(Wire, Wire),
    Sub(Wire, Wire),
    Dot(Vec<(Wire, Wire)>),
}

pub struct Fold {
    ops: Vec<Op>,
    output: Ext,
    arity: usize,
}
impl Fold {
    fn push(&mut self, op: Op) -> Wire {
        let id = self.ops.len();
        self.ops.push(op);
        id
    }
    fn product(&mut self, a: Wire, b: Wire) -> Wire {
        self.push(Op::Dot(vec![(a, b)]))
    }
    fn scale(&mut self, a: Ext, b: Wire) -> Ext {
        a.map(|w| self.product(w, b))
    }
    fn plus(&mut self, a: Ext, b: Ext) -> Ext {
        std::array::from_fn(|i| self.push(Op::Add(a[i], b[i])))
    }
    fn minus(&mut self, a: Ext, b: Ext) -> Ext {
        std::array::from_fn(|i| self.push(Op::Sub(a[i], b[i])))
    }
    fn mul(&mut self, a: Ext, b: Ext) -> Ext {
        let terms: [Wire; 15] = std::array::from_fn(|k| {
            let products = (0..8)
                .filter(|&i| i <= k && k - i < 8)
                .map(|i| (a[i], b[k - i]))
                .collect::<Vec<_>>();
            let mut sums = products
                .chunks(4)
                .map(|g| self.push(Op::Dot(g.to_vec())))
                .collect::<Vec<_>>()
                .into_iter();
            let mut result = sums.next().unwrap();
            for x in sums {
                result = self.push(Op::Add(result, x));
            }
            result
        });
        // BabyBear's degree-eight extension uses T^8 = 11.
        let w = self.push(Op::Constant(11));
        std::array::from_fn(|i| {
            if i < 7 {
                let high = self.product(w, terms[i + 8]);
                self.push(Op::Add(terms[i], high))
            } else {
                terms[i]
            }
        })
    }

    fn pair(&mut self, a: Ext, b: Ext, t: Ext, half: Wire) -> Ext {
        let sum = self.plus(a, b);
        let diff = self.minus(a, b);
        let odd = self.mul(diff, t);
        let sum = self.plus(sum, odd);
        self.scale(sum, half)
    }

    pub fn new(arity: usize) -> Self {
        assert!(matches!(arity, 2 | 4));
        let mut f = Self {
            ops: Vec::new(),
            output: [0; 8],
            arity,
        };
        let row: Vec<Ext> = (0..arity)
            .map(|j| std::array::from_fn(|k| f.push(Op::Input(8 * j + k))))
            .collect();
        let beta = std::array::from_fn(|k| f.push(Op::Input(8 * arity + k)));
        let s = f.push(Op::Input(8 * arity + 8));
        let half = f.push(Op::Constant(P.div_ceil(2)));
        let t = f.scale(beta, s);
        let u = f.pair(row[0], row[1], t, half);
        f.output = if arity == 2 {
            u
        } else {
            // Bit-reversed coset order is [s,-s,i*s,-i*s].
            let inv_i = f.push(Op::Constant(
                BabyBear::two_adic_generator(2)
                    .inverse()
                    .as_canonical_u32()
                    .into(),
            ));
            let ti = f.scale(t, inv_i);
            let v = f.pair(row[2], row[3], ti, half);
            let tsq = f.mul(t, t);
            f.pair(u, v, tsq, half)
        };
        f
    }

    pub fn source(&self) -> Result<String> {
        let mut s = format!("def bb_fold{}(row, beta, inv_s, out):\n", self.arity);
        for (i, op) in self.ops.iter().enumerate() {
            write!(s, "    v{i} = ")?;
            match op {
                Op::Input(k) if *k < 8 * self.arity => writeln!(s, "row[GEN ** {k}]")?,
                Op::Input(k) if *k < 8 * self.arity + 8 => {
                    writeln!(s, "beta[GEN ** {}]", k - 8 * self.arity)?
                }
                Op::Input(_) => writeln!(s, "inv_s")?,
                Op::Constant(v) => writeln!(s, "{v}")?,
                Op::Add(a, b) => writeln!(s, "bb_add(v{a},v{b})")?,
                Op::Sub(a, b) => writeln!(s, "bb_sub(v{a},v{b})")?,
                Op::Dot(ps) => {
                    let ts = ps
                        .iter()
                        .map(|(a, b)| format!("bb_term(v{a},v{b})"))
                        .collect::<Vec<_>>();
                    writeln!(
                        s,
                        "bb_reduce({}, {})",
                        ts.join("*"),
                        if ps.len() == 1 { 31 } else { 33 }
                    )?;
                }
            }
        }
        for (i, v) in self.output.iter().enumerate() {
            writeln!(s, "    out[GEN ** {i}] = v{v}")?;
        }
        writeln!(s, "    return")?;
        Ok(s)
    }

    pub fn apply(
        &self,
        row: &[u64],
        beta: &[u64],
        inv_s: u64,
        advice: &mut Vec<Vec<E>>,
    ) -> [u64; 8] {
        let inputs: Vec<_> = row.iter().chain(beta).copied().chain([inv_s]).collect();
        let mut v = Vec::<u64>::new();
        for op in &self.ops {
            let integer = match op {
                Op::Input(k) => {
                    v.push(inputs[*k]);
                    continue;
                }
                Op::Constant(k) => {
                    v.push(*k);
                    continue;
                }
                Op::Add(a, b) => v[*a] + v[*b],
                Op::Sub(a, b) => v[*a] + P - v[*b],
                Op::Dot(terms) => terms.iter().map(|(a, b)| v[*a] * v[*b]).sum(),
            };
            v.push(reduce(integer, advice));
        }
        self.output.map(|i| v[i])
    }
}

fn reduce(value: u64, advice: &mut Vec<Vec<E>>) -> u64 {
    let r = value % P;
    advice.push(vec![E::new(value / P, 0), E::new(r, 0)]);
    r
}

pub struct Round {
    pub offset: usize,
    pub arity: usize,
    weights: Vec<u64>,
}
impl Round {
    pub fn new(total_depth: usize, current: usize, arity: usize) -> Self {
        let depth = current - arity.ilog2() as usize;
        let g = BabyBear::two_adic_generator(current).inverse();
        let weights = (0..depth)
            .map(|k| u64::from(g.exp_power_of_2(depth - k - 1).as_canonical_u32()))
            .collect();
        Self {
            offset: total_depth - depth,
            arity,
            weights,
        }
    }
    pub fn source(&self, round: usize) -> Result<String> {
        let mut s = format!(
            "def fri_round_{round}(row, bits: StackBuf(DEPTH), beta, out):\n    inv_s = 1\n"
        );
        for (k, w) in self.weights.iter().enumerate() {
            let bit = self.offset + k;
            writeln!(s, "    inv_s = bb_mul(inv_s, 1 + bits[{bit}] * (1 + {w}))")?;
        }
        writeln!(
            s,
            "    bb_fold{}(row,beta,inv_s,out)\n    return",
            self.arity
        )?;
        Ok(s)
    }
    pub fn inverse(&self, index: usize, advice: &mut Vec<Vec<E>>) -> u64 {
        let mut s = 1;
        for (k, w) in self.weights.iter().enumerate() {
            let x = if (index >> (self.offset + k)) & 1 == 1 {
                *w
            } else {
                1
            };
            s = reduce(s * x, advice);
        }
        s
    }
}

pub fn raw(bytes: &[u8], n: usize) -> Result<Vec<u64>> {
    ensure!(bytes.len() >= 4 * n, "truncated FRI row");
    bytes[..4 * n]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| {
            let x = u64::from(u32::from_le_bytes(*b));
            ensure!(x < P, "noncanonical FRI field encoding");
            Ok(x)
        })
        .collect()
}

pub struct Folds {
    circuits: [Fold; 2],
    rounds: Vec<Round>,
}

impl Folds {
    pub fn new(depth: usize, blowup: usize) -> Self {
        let mut rounds = Vec::new();
        let mut current = depth;
        while current > blowup {
            let bits = 2.min(current - blowup);
            rounds.push(Round::new(depth, current, 1 << bits));
            current -= bits;
        }
        Self {
            circuits: [Fold::new(2), Fold::new(4)],
            rounds,
        }
    }
    pub fn source(&self) -> Result<String> {
        let mut s = include_str!("fold_arithmetic.py").to_string();
        for f in &self.circuits {
            s.push_str(&f.source()?);
        }
        for (i, r) in self.rounds.iter().enumerate() {
            s.push_str(&r.source(i)?);
        }
        Ok(s)
    }
    pub fn reader(&self, r: usize) -> String {
        format!(
            "    for k in unroll(0, {}):\n        bb_unpack(row[1+k], captured * GEN ** (4*k))\n",
            self.rounds[r].arity * 2
        )
    }
    pub fn check(&self, i: usize) -> Result<String> {
        let r = &self.rounds[i];
        let mut s = String::new();
        if i > 0 {
            let offset = self.rounds[i - 1].offset;
            s.push_str("    address = 1\n");
            for k in 0..r.arity.ilog2() as usize {
                writeln!(
                    s,
                    "    address = address * (1 + bits[{}] * (1 + GEN ** {}))",
                    offset + k,
                    8 << k
                )?;
            }
            writeln!(
                s,
                "    for k in unroll(0, 8):\n        assert folded_{}[GEN ** k] == values_{i}[address * GEN ** k]",
                i - 1
            )?;
        }
        writeln!(
            s,
            "    folded_{i} = HeapBuf(8)\n    fri_round_{i}(values_{i}, bits, challenges * GEN ** {}, folded_{i})",
            8 * (i + 3)
        )?;
        if i + 1 == self.rounds.len() {
            writeln!(
                s,
                "    final_values = HeapBuf(8)\n    bb_unpack(final[1], final_values)\n    bb_unpack(final[GEN], final_values * GEN ** 4)\n    for k in unroll(0,8):\n        assert final_values[GEN ** k] == folded_{i}[GEN ** k]"
            )?;
        }
        Ok(s)
    }
    pub fn apply(
        &self,
        index: usize,
        rows: &[Vec<u8>],
        betas: &[u64],
        final_poly: &[u64],
        advice: &mut Vec<Vec<E>>,
    ) -> Result<()> {
        let mut previous = None;
        for (i, (r, bytes)) in self.rounds.iter().zip(rows).enumerate() {
            let row = raw(bytes, 8 * r.arity)?;
            let off = r.offset - r.arity.ilog2() as usize;
            let slot = ((index >> off) % r.arity) * 8;
            if let Some(value) = previous {
                ensure!(
                    row[slot..slot + 8] == value,
                    "FRI folded opening mismatch at round {i}"
                );
            }
            let s = r.inverse(index, advice);
            previous = Some(self.circuits[r.arity.ilog2() as usize - 1].apply(
                &row,
                &betas[8 * i..8 * i + 8],
                s,
                advice,
            ));
        }
        ensure!(
            previous
                .as_ref()
                .is_some_and(|x| x.as_slice() == final_poly),
            "FRI final coefficient mismatch"
        );
        Ok(())
    }
}
