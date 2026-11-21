//! Couple a real trace commitment to a trace whose witness columns vanish on H.
use super::{Domain, F, Pcs, PublicCoins, X, polynomial_through};
use p3_commit::{Pcs as PolynomialCommitment, PolynomialSpace, UnivariateStarkPcs};
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::{ExtensionField, Field, PrimeCharacteristicRing, extension::HasFrobenius};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use rand::{RngExt, rngs::StdRng};

/// Return two sets of LDEs for the three batches in a record proof. The
/// independent randomization matrix is coupled identically across experiments.
pub(super) fn matrices(
    pcs: &Pcs,
    log_h: usize,
    log_rows: usize,
    z: X,
    queries: &[X],
    weights: &[[F; 8]],
    rng: &mut StdRng,
) -> (RowMajorMatrix<F>, [RowMajorMatrix<F>; 2]) {
    let n = 1 << log_h;
    let size = 1 << log_rows;
    let width = weights.len();
    let trace_domain = Domain::new(F::ONE, log_h).unwrap();
    let committed_domain = Domain::new(F::ONE, log_h + 1).unwrap();
    let lde = Domain::new(F::GENERATOR, log_rows).unwrap();
    let rows = RowMajorMatrix::new((0..n * width).map(|_| rng.random()).collect(), width);
    let (_, trace_data) = <Pcs as PolynomialCommitment<X, PublicCoins>>::commit(
        pcs,
        [(committed_domain, rows.clone())],
    )
    .unwrap();
    let (_, random_data) =
        <Pcs as UnivariateStarkPcs<X, PublicCoins>>::get_opt_randomization_poly_commitment(
            pcs,
            [committed_domain],
        )
        .unwrap()
        .unwrap();
    let materialize = |data| {
        let m = <Pcs as UnivariateStarkPcs<X, PublicCoins>>::get_evaluations_on_domain_no_random(
            pcs, data, 0, lde,
        );
        let mut values = Vec::with_capacity(m.width() * size);
        for row in 0..size {
            let i = row.reverse_bits() >> (usize::BITS as usize - log_rows);
            values.extend_from_slice(&m.row_slice(i).unwrap());
        }
        RowMajorMatrix::new(values, m.width())
    };
    let honest = materialize(&trace_data);
    let random = materialize(&random_data);
    let mut simulated = honest.clone();
    let points = queries.iter().copied().chain(z.galois_orbit());
    let mut opened = Vec::new();
    for x in points {
        for y in [x, trace_domain.next_point(x).unwrap()] {
            if !opened.contains(&y) {
                opened.push(y);
            }
        }
    }
    assert!(opened.len() <= n);
    let dft = Radix2DitParallel::default();
    let expand = |mut coeffs: Vec<F>| {
        coeffs.resize(size, F::ZERO);
        dft.coset_dft(coeffs, F::GENERATOR)
    };
    for (k, mix) in weights.iter().enumerate() {
        let raw = dft.idft(rows.values[k..].iter().step_by(width).copied().collect());
        let samples: Vec<_> = opened
            .iter()
            .map(|&x| {
                let numerator = raw.iter().rev().fold(X::ZERO, |v, &c| v * x + c);
                (x, numerator / trace_domain.vanishing_poly_at_point(x))
            })
            .collect();
        let shift: Vec<F> = polynomial_through(&samples)
            .into_iter()
            .map(|v| v.as_base().unwrap())
            .collect();
        let mut correction = vec![F::ZERO; 2 * n];
        for (i, &v) in raw.iter().enumerate() {
            correction[i] -= v;
        }
        for (i, v) in shift.into_iter().enumerate() {
            correction[i] -= v;
            correction[n + i] += v;
        }
        let adjustment = expand(correction);
        for (i, delta) in adjustment.into_iter().enumerate() {
            let row = i.reverse_bits() >> (usize::BITS as usize - log_rows);
            let at = row * (width + 8);
            simulated.values[at + k] += delta;
            for (j, &b) in mix.iter().enumerate() {
                simulated.values[at + width + j] -= delta * b;
            }
        }
    }
    assert_ne!(honest.values, simulated.values);
    // Recover each witness column independently from the actual LDE, checking
    // the subgroup values and degree bound of the transported commitment.
    assert!(rows.values.iter().any(|&x| x != F::ZERO));
    for k in 0..width {
        let evals: Vec<_> = (0..size)
            .map(|i| {
                let row = i.reverse_bits() >> (usize::BITS as usize - log_rows);
                simulated.values[row * (width + 8) + k]
            })
            .collect();
        let coefficients = dft.coset_idft(evals, F::GENERATOR);
        assert!(coefficients[2 * n..].iter().all(|&c| c == F::ZERO));
        assert!((0..n).all(|i| coefficients[i] + coefficients[n + i] == F::ZERO));
    }
    (random, [honest, simulated])
}
