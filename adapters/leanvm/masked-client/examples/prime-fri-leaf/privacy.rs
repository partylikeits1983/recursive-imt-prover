//! Exercise the public-coin algebraic simulator with the record AIR and stock
//! STARK verifier. Compiled only into the test executable. The verifier coins
//! below are fixed before the trace is constructed, as in the fixed-coin lemma.
mod quotient;
mod trace;

use super::{Challenge as X, MembershipAir, Pcs, setup};
use p3_air::{Air, BaseAir, RowWindow};
use p3_baby_bear::BabyBear as F;
use p3_challenger::{
    CanObserve, CanSample, CanSampleBits, FieldChallenger, GrindingChallenger, HashChallenger,
    SerializingChallenger32,
};
use p3_commit::{
    Pcs as PolynomialCommitment, PeriodicColumns, PolynomialSpace, UnivariateStarkPcs,
};
use p3_field::{
    BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField, batch_multiplicative_inverse,
    coset::TwoAdicMultiplicativeCoset, extension::HasFrobenius,
};
use p3_matrix::{
    Matrix,
    dense::{RowMajorMatrix, RowMajorMatrixView},
    stack::VerticalPair,
};
use p3_symmetric::CryptographicHasher;
use p3_uni_stark::{
    AirLayout, Commitments, OpenedValues, Proof, StarkConfig, StarkGenericConfig,
    VerifierConstraintFolder, get_log_num_quotient_chunks, verify,
};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

type Domain = TwoAdicMultiplicativeCoset<F>;
type PublicConfig = StarkConfig<Pcs, X, PublicCoins>;
type OracleChallenger = SerializingChallenger32<F, HashChallenger<u8, TestOracle, 32>>;
type OracleConfig = StarkConfig<Pcs, X, OracleChallenger>;
type Replies = Arc<Mutex<HashMap<Vec<u8>, [u8; 32]>>>;

// The table is shared across clones of one oracle. An existing input always
// returns its assigned digest, including rejections and challenger refills.
#[derive(Clone)]
struct TestOracle {
    tape: Arc<Vec<[u8; 32]>>,
    entries: Replies,
    start: usize,
    frozen: bool,
}

impl TestOracle {
    fn new(tape: Arc<Vec<[u8; 32]>>, entries: Replies) -> Self {
        let start = entries.lock().unwrap().len();
        Self {
            tape,
            entries,
            start,
            frozen: false,
        }
    }
    fn challenger(&self) -> OracleChallenger {
        OracleChallenger::from_hasher(vec![5, 2], self.clone())
    }
}

impl CryptographicHasher<u8, [u8; 32]> for TestOracle {
    fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 32] {
        let input: Vec<_> = super::fs::TAG.iter().copied().chain(input).collect();
        let mut table = self.entries.lock().unwrap();
        if let Some(digest) = table.get(&input) {
            return *digest;
        }
        if self.frozen {
            return p3_keccak::Keccak256Hash.hash_slice(&input);
        }
        let digest = self.tape[table.len() - self.start];
        table.insert(input, digest);
        digest
    }
}

#[derive(Clone)]
struct PublicCoins {
    scalars: Arc<Vec<F>>,
    queries: Arc<Vec<usize>>,
    next_scalar: usize,
    next_query: usize,
    log_rows: usize,
}

impl<T> CanObserve<T> for PublicCoins {
    fn observe(&mut self, _: T) {}
}
impl CanSample<F> for PublicCoins {
    fn sample(&mut self) -> F {
        let value = self.scalars[self.next_scalar];
        self.next_scalar += 1;
        value
    }
}
impl CanSample<X> for PublicCoins {
    fn sample(&mut self) -> X {
        X::from_basis_coefficients_fn(|_| -> F { self.sample() })
    }
}
impl CanSampleBits<usize> for PublicCoins {
    fn sample_bits(&mut self, bits: usize) -> usize {
        assert_eq!(bits, self.log_rows);
        let query = self.queries[self.next_query];
        self.next_query += 1;
        query
    }
}
impl GrindingChallenger for PublicCoins {
    type Witness = F;
    fn grind(&mut self, bits: usize) -> F {
        assert_eq!(bits, 0);
        F::ZERO
    }
    fn check_witness(&mut self, bits: usize, witness: F) -> bool {
        bits == 0 && witness == F::ZERO
    }
}
impl FieldChallenger<F> for PublicCoins {}

// Interpolate one row at z from a full coset of evaluations. Multiplying z
// by the original trace generator rotates the coset rows by two positions.
fn ood_rows(matrix: &impl Matrix<F>, z: X) -> [Vec<X>; 2] {
    let m = matrix.height();
    let grid: Vec<F> = F::two_adic_generator(m.ilog2() as usize)
        .shifted_powers(F::GENERATOR)
        .take(m)
        .collect();
    let shift_power = F::GENERATOR.exp_u64(m as u64);
    let common = (z.exp_u64(m as u64) - shift_power) * (F::from_usize(m) * shift_power).inverse();
    let differences: Vec<_> = grid.iter().map(|&x| z - x).collect();
    let inverses = batch_multiplicative_inverse(&differences);
    let mut out = [vec![X::ZERO; matrix.width()], vec![X::ZERO; matrix.width()]];
    let weights: Vec<_> = grid
        .iter()
        .zip(inverses)
        .map(|(&x, inv)| common * x * inv)
        .collect();
    for i in 0..m {
        let row = matrix.row_slice(i).unwrap();
        for (result, weight) in out.iter_mut().zip([weights[i], weights[(i + m - 2) % m]]) {
            for (v, &f) in result.iter_mut().zip(row.iter()) {
                *v += weight * f;
            }
        }
    }
    out
}

fn quotient_at(
    air: &MembershipAir,
    public: &[F],
    trace_domain: Domain,
    current: &[X],
    next: &[X],
    x: X,
    alpha: X,
) -> X {
    let periodic = air.periodic_columns();
    let periodic = PeriodicColumns::new(&periodic, trace_domain.size()).unwrap();
    let values = trace_domain.evaluate_periodic_columns_at(periodic, x);
    let selectors = trace_domain.selectors_at_point(x);
    let empty = RowMajorMatrixView::new(&[], 0);
    let mut folder = VerifierConstraintFolder::<PublicConfig> {
        main: VerticalPair::new(
            RowMajorMatrixView::new_row(current),
            RowMajorMatrixView::new_row(next),
        ),
        preprocessed: VerticalPair::new(empty, empty),
        preprocessed_window: RowWindow::from_two_rows(&[], &[]),
        public_values: public,
        periodic_values: &values,
        is_first_row: selectors.is_first_row,
        is_last_row: selectors.is_last_row,
        is_transition: selectors.is_transition,
        alpha,
        accumulator: X::ZERO,
    };
    air.eval(&mut folder);
    folder.accumulator * selectors.inv_vanishing
}

// The base-coordinate openings at z determine Q on z's entire Frobenius
// orbit. Build a low-degree extension-valued polynomial matching all of them
// and all queried base points. Newton coefficients are converted to monomials
// so evaluating on the large base-field quotient domain only scales by F.
fn polynomial_through(samples: &[(X, X)]) -> Vec<X> {
    let mut divided: Vec<_> = samples.iter().map(|p| p.1).collect();
    for width in 1..samples.len() {
        for i in (width..samples.len()).rev() {
            divided[i] = (divided[i] - divided[i - 1]) / (samples[i].0 - samples[i - width].0);
        }
    }
    let mut polynomial = vec![*divided.last().unwrap()];
    for i in (0..samples.len() - 1).rev() {
        let mut next = vec![X::ZERO; polynomial.len() + 1];
        for (j, a) in polynomial.into_iter().enumerate() {
            next[j] -= samples[i].0 * a;
            next[j + 1] += a;
        }
        next[0] += divided[i];
        polynomial = next;
    }
    polynomial
}

fn simulate(air: &MembershipAir, public: &[F], config: &PublicConfig) -> Proof<PublicConfig> {
    let n = air.height();
    let log_n = n.ilog2() as usize;
    let pcs = config.pcs();
    let mut coins = config.initialise_challenger();
    let alpha: X = coins.sample();
    let z: X = coins.sample();
    let trace_domain = Domain::new(F::ONE, log_n).unwrap();
    let doubled = Domain::new(F::ONE, log_n + 1).unwrap();
    let lde_domain = Domain::new(F::GENERATOR, coins.log_rows).unwrap();
    let layout = AirLayout::from_air::<F>(air);
    let chunks = 2 << get_log_num_quotient_chunks::<F, _>(air, layout, n, 1);
    let quotient_domain = doubled.create_disjoint_domain(n * chunks);

    let dummy = RowMajorMatrix::new(vec![F::ZERO; n * air.width()], air.width());
    let (trace, data) =
        <Pcs as PolynomialCommitment<X, PublicCoins>>::commit(pcs, [(doubled, dummy)]).unwrap();
    let small = <Pcs as UnivariateStarkPcs<X, PublicCoins>>::get_evaluations_on_domain(
        pcs,
        &data,
        0,
        Domain::new(F::GENERATOR, log_n + 1).unwrap(),
    );
    let [mut current, mut next] = ood_rows(&small, z);
    let full = <Pcs as UnivariateStarkPcs<X, PublicCoins>>::get_evaluations_on_domain(
        pcs, &data, 0, lde_domain,
    );
    let mut samples = Vec::new();
    for point in z.galois_orbit() {
        if samples.iter().any(|&(x, _)| x == point) {
            break;
        }
        let q = quotient_at(air, public, trace_domain, &current, &next, point, alpha);
        samples.push((point, q));
        for v in current.iter_mut().chain(&mut next) {
            *v = v.frobenius();
        }
    }
    let size = full.height();
    let generator = F::two_adic_generator(coins.log_rows);
    for &position in coins.queries.iter() {
        let i = position.reverse_bits() >> (usize::BITS as usize - coins.log_rows);
        let x = X::from(F::GENERATOR * generator.exp_u64(i as u64));
        if samples.iter().any(|&(p, _)| p == x) {
            continue;
        }
        let row = |idx| {
            full.row_slice(idx)
                .unwrap()
                .iter()
                .copied()
                .map(X::from)
                .collect::<Vec<_>>()
        };
        let q = quotient_at(
            air,
            public,
            trace_domain,
            &row(i),
            &row((i + size / n) % size),
            x,
            alpha,
        );
        samples.push((x, q));
    }
    let poly = polynomial_through(&samples);
    for &(x, q) in &samples {
        assert_eq!(poly.iter().rev().fold(X::ZERO, |y, &a| y * x + a), q);
    }
    let vals = F::two_adic_generator(quotient_domain.log_size())
        .shifted_powers(quotient_domain.shift())
        .take(quotient_domain.size())
        .map(|x| poly.iter().rev().fold(X::ZERO, |v, &a| v * x + a))
        .collect();
    let (quotient_chunks, quotients) =
        <Pcs as UnivariateStarkPcs<X, PublicCoins>>::commit_quotient(
            pcs,
            quotient_domain,
            RowMajorMatrix::new_col(vals).flatten_to_base(),
            chunks,
        )
        .unwrap();
    let (random, random_data) =
        <Pcs as UnivariateStarkPcs<X, PublicCoins>>::get_opt_randomization_poly_commitment(
            pcs,
            [doubled],
        )
        .unwrap()
        .unwrap();
    let rounds = vec![
        (&random_data, vec![vec![z]]).into(),
        (&data, vec![vec![z, trace_domain.next_point(z).unwrap()]]).into(),
        (&quotients, vec![vec![z]; chunks]).into(),
    ];
    let (values, opening_proof) =
        <Pcs as UnivariateStarkPcs<X, PublicCoins>>::open_with_preprocessing(
            pcs, rounds, &mut coins, None,
        )
        .unwrap();
    assert_eq!(coins.next_query, coins.queries.len());
    Proof {
        commitments: Commitments {
            trace,
            quotient_chunks,
            random: Some(random),
        },
        opened_values: OpenedValues {
            trace_local: values[1][0][0].clone(),
            trace_next: Some(values[1][0][1].clone()),
            quotient_chunks: values[2].iter().map(|m| m[0].clone()).collect(),
            random: Some(values[0][0][0].clone()),
            preprocessed: None,
        },
        opening_proof,
        degree_bits: air.degree_bits(),
        ood_pow_witness: F::ZERO,
    }
}

fn simulate_batch(count: usize) {
    let air = MembershipAir::record();
    let (production, security) = setup(&air, 5, None).unwrap();
    let log_rows = air.degree_bits() + 5;
    let mut rng = StdRng::from_seed([19; 32]);
    let shared: Replies = Default::default();
    let mut previous = [0u8; 32];
    let mut saved = Vec::with_capacity(count);
    for index in 0..count {
        // Every proof has fresh random-oracle replies and fresh PCS coins. The
        // table retains all earlier queries. Later public inputs depend on a
        // digest of the previous simulated proof.
        let tape: Arc<Vec<[u8; 32]>> = Arc::new((0..128).map(|_| rng.random()).collect());
        let preview = TestOracle::new(tape.clone(), Default::default());
        let mut draws = preview.challenger();
        let mut scalars = vec![];
        for phase in 0..3 + air.degree_bits().div_ceil(2) {
            draws.observe(F::from_usize(phase));
            let challenge: X = draws.sample();
            scalars.extend_from_slice(challenge.as_basis_coefficients_slice());
        }
        draws.observe(F::NEG_ONE);
        let coins = PublicCoins {
            scalars: Arc::new(scalars),
            queries: Arc::new(
                (0..security.fri_num_queries)
                    .map(|_| draws.sample_bits(log_rows))
                    .collect(),
            ),
            next_scalar: 0,
            next_query: 0,
            log_rows,
        };
        let config = PublicConfig::new(production.pcs().clone(), coins);
        let mut public: Vec<_> = (0..48).map(|_| F::from_u16(rng.random())).collect();
        for (limb, bytes) in public.iter_mut().zip(previous.as_chunks::<2>().0) {
            *limb = F::from_u16(u16::from_le_bytes(*bytes));
        }
        let simulated = simulate(&air, &public, &config);
        verify(&config, &air, &simulated, &public).unwrap();
        let wire = postcard::to_allocvec(&simulated).unwrap();
        let oracle = TestOracle::new(tape, shared.clone());
        let proof: Proof<OracleConfig> = postcard::from_bytes(&wire).unwrap();
        let config = OracleConfig::new(production.pcs().clone(), oracle.challenger());
        verify(&config, &air, &proof, &public).unwrap();
        let programmed = shared.lock().unwrap().len() - oracle.start;
        assert_eq!(programmed, preview.entries.lock().unwrap().len());
        let ordinary: Proof<super::Config> = postcard::from_bytes(&wire).unwrap();
        assert!(verify(&production, &air, &ordinary, &public).is_err());
        eprintln!(
            "record simulator client={index} bytes={} programmed_challenger_queries={programmed}",
            wire.len()
        );
        previous = p3_keccak::Keccak256Hash.hash_slice(&wire);
        saved.push((public, wire));
    }
    let mut oracle = TestOracle::new(Arc::new(vec![]), shared);
    oracle.frozen = true;
    let replay = OracleConfig::new(production.pcs().clone(), oracle.challenger());
    for (mut public, wire) in saved {
        let proof: Proof<OracleConfig> = postcard::from_bytes(&wire).unwrap();
        verify(&replay, &air, &proof, &public).unwrap();
        public[0] += F::ONE;
        assert!(verify(&replay, &air, &proof, &public).is_err());
    }
}

#[test]
#[ignore = "full depth-32 masked PCS commitments and FRI"]
fn record_public_coin_view_can_be_generated_without_a_private_record() {
    simulate_batch(1);
}

#[test]
#[ignore = "sixteen full depth-32 masked PCS commitments and FRI"]
fn sixteen_adaptive_record_views_share_one_programmed_oracle() {
    simulate_batch(16);
}
