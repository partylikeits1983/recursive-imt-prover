//! Exercise the fixed-coin coupling with the hiding PCS's actual quotient LDEs.
use super::{Domain, F, MembershipAir, Pcs, PublicCoins, X, polynomial_through, setup};
use p3_commit::{PolynomialSpace, UnivariateStarkPcs};
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::{
    BasedVectorSpace, ExtensionField, Field, PrimeCharacteristicRing, TwoAdicField,
    extension::HasFrobenius,
};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use p3_uni_stark::StarkGenericConfig;
use rand::{RngExt, SeedableRng, rngs::StdRng};
use std::sync::Arc;

fn eval(coefficients: &[F], x: X) -> X {
    coefficients.iter().rev().fold(X::ZERO, |v, &c| v * x + c)
}

// 1 = sum_j b_j * alpha^(j+1). The minimal polynomial also handles alpha
// in a proper subfield. Unused entries of the eight-element basis stay zero.
fn cancellation_weights(alpha: X) -> [F; 8] {
    assert_ne!(alpha, X::ZERO);
    let mut polynomial = vec![X::ONE];
    let mut x = alpha;
    loop {
        polynomial.push(X::ZERO);
        for i in (1..polynomial.len()).rev() {
            polynomial[i] = polynomial[i - 1] - x * polynomial[i];
        }
        polynomial[0] *= -x;
        x = x.frobenius();
        if x == alpha {
            break;
        }
    }
    let scale = -polynomial[0].inverse();
    let mut weights = [F::ZERO; 8];
    for (w, coefficient) in weights.iter_mut().zip(&polynomial[1..]) {
        *w = (*coefficient * scale).as_base().unwrap();
    }
    assert_eq!(eval(&weights, alpha) * alpha, X::ONE);
    weights
}

fn mask_polynomials(domains: &[Domain], c: &[F], opened: &[X], raw: &[Vec<F>]) -> Vec<Vec<F>> {
    let mut constraints = vec![Vec::new(); domains.len()];
    for &x in opened {
        let mut shifts = vec![X::ZERO; domains.len()];
        let mut exceptional = None;
        for (j, d) in domains.iter().enumerate() {
            let v = d.vanishing_poly_at_point(x);
            let q = eval(&raw[j], x);
            if v == X::ZERO {
                assert_eq!(q, X::ZERO);
                assert!(exceptional.replace(j).is_none());
            } else {
                shifts[j] = q / v;
            }
        }
        let sum: X = shifts.iter().zip(c).map(|(&t, &ci)| t * ci).sum();
        if let Some(k) = exceptional {
            shifts[k] = -sum * c[k].inverse();
        } else {
            assert_eq!(sum, X::ZERO);
        }
        for (samples, t) in constraints.iter_mut().zip(shifts) {
            samples.push((x, t));
        }
    }
    // Only the first masks are free. Derive the last using Plonky3's actual
    // coefficient constraint, independently of its requested last openings.
    let mut delta: Vec<Vec<F>> = constraints[..domains.len() - 1]
        .iter()
        .map(|samples| {
            polynomial_through(samples)
                .into_iter()
                .map(|v| v.as_base().unwrap())
                .collect()
        })
        .collect();
    delta.push(
        (0..opened.len())
            .map(|i| {
                -delta.iter().zip(c).map(|(r, &ci)| r[i] * ci).sum::<F>()
                    * c[domains.len() - 1].inverse()
            })
            .collect(),
    );
    for (j, d) in domains.iter().enumerate() {
        for &x in opened {
            assert_eq!(
                d.vanishing_poly_at_point(x) * eval(&delta[j], x),
                eval(&raw[j], x)
            );
        }
    }

    delta
}

fn column_weights(alpha: X, count: usize) -> Vec<[F; 8]> {
    let inverse = cancellation_weights(alpha);
    let mut current = [F::ZERO; 8];
    current[0] = F::ONE;
    let mut weights = vec![[F::ZERO; 8]; count];
    for i in (0..count).rev() {
        let constant = current[0];
        for j in 0..8 {
            current[j] = current.get(j + 1).copied().unwrap_or(F::ZERO) + constant * inverse[j];
        }
        assert_eq!(
            eval(&current, alpha) * alpha.exp_u64(count as u64),
            alpha.exp_u64(i as u64)
        );
        weights[i] = current;
    }
    weights
}

#[test]
fn quotient_mask_transport_preserves_the_disclosures_and_entire_fri_input() {
    check_transport(false);
}

#[test]
fn transport_handles_repeated_queries_and_proper_subfield_challenges() {
    check_transport(true);
}

fn check_transport(repeated_queries: bool) {
    const LOG_H: usize = 8;
    const CHUNKS: usize = 4;
    const REAL: usize = 8;
    let (config, security) = setup(&MembershipAir::record(), 5, None).unwrap();
    let h = 1 << LOG_H;
    let domains = Domain::new(F::GENERATOR, LOG_H + 2)
        .unwrap()
        .split_domains(CHUNKS);
    let mut rng = StdRng::seed_from_u64(120381);
    let (z, alpha): (X, X) = if repeated_queries {
        let theta = X::from_basis_coefficients_fn(|k| F::from_bool(k == 1));
        (theta.square(), X::from(F::GENERATOR))
    } else {
        (rng.random(), rng.random())
    };
    let weights = column_weights(alpha, REAL);
    let mut query_points: Vec<X> = domains.iter().map(|d| X::from(d.first_point())).collect();
    // Visit every exceptional chunk where division by v_j is impossible,
    // then fill the rest of an actual 52-query budget with off-chunk rows.
    let lde_gen = F::two_adic_generator(LOG_H + 6);
    for i in 0..security.fri_num_queries - CHUNKS {
        let point = if repeated_queries && i % 2 == 0 {
            query_points[i % CHUNKS]
        } else {
            X::from(F::GENERATOR * lde_gen.exp_u64((16 * i + 1) as u64))
        };
        query_points.push(point);
    }
    let mut opened = Vec::new();
    for point in query_points.iter().copied().chain(z.galois_orbit()) {
        if !opened.contains(&point) {
            opened.push(point);
        }
    }
    if repeated_queries {
        assert_eq!(
            z.galois_orbit()
                .into_iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            4
        );
        assert!(opened.len() < query_points.len());
    }
    let dft = Radix2DitParallel::default();
    let mut raw = Vec::new();
    let mut input = Vec::new();
    for &domain in &domains {
        let mut rows = Vec::with_capacity(h * REAL);
        for x in F::two_adic_generator(LOG_H)
            .shifted_powers(domain.shift())
            .take(h)
        {
            let vanish: F = opened
                .iter()
                .map(|&point| X::from(x) - point)
                .product::<X>()
                .as_base()
                .unwrap();
            for k in 0..REAL {
                rows.push(
                    vanish
                        * (x.exp_u64(2 * h as u64 + k as u64)
                            + x * F::from_usize(3 + k)
                            + F::from_usize(7 + 2 * k)),
                );
            }
        }
        let polys: Vec<_> = (0..REAL)
            .map(|k| {
                dft.coset_idft(
                    rows[k..].iter().step_by(REAL).copied().collect(),
                    domain.shift(),
                )
            })
            .collect();
        raw.push(polys);
        input.push((domain, RowMajorMatrix::new(rows, REAL)));
    }
    let masked =
        <Pcs as UnivariateStarkPcs<X, PublicCoins>>::get_quotient_ldes(config.pcs(), input, CHUNKS)
            .unwrap();
    let c: Vec<F> = domains
        .iter()
        .enumerate()
        .map(|(j, d)| {
            domains
                .iter()
                .enumerate()
                .filter(|&(k, _)| k != j)
                .map(|(_, other)| other.vanishing_poly_at_point(d.first_point()))
                .product::<F>()
                .inverse()
        })
        .collect();
    // Transport all eight quotient coordinates at once. Each column has its
    // own raw difference and a constrained final mask.
    let deltas: Vec<_> = (0..REAL)
        .map(|col| {
            let polys = raw
                .iter()
                .map(|chunk| chunk[col].clone())
                .collect::<Vec<_>>();
            mask_polynomials(&domains, &c, &opened, &polys)
        })
        .collect();
    let size = masked[0].height();
    let expand = |coeffs: &[F]| {
        let mut full = coeffs.to_vec();
        full.resize(size, F::ZERO);
        dft.coset_dft(full, F::GENERATOR)
    };
    let quotient_grid: Vec<Vec<_>> = raw
        .iter()
        .map(|chunk| chunk.iter().map(|p| expand(p)).collect())
        .collect();
    let delta_grid: Vec<Vec<_>> = deltas
        .iter()
        .map(|coordinate| coordinate.iter().map(|p| expand(p)).collect())
        .collect();
    let mut transported = masked.clone();
    let mut queries = vec![None; query_points.len()];
    let mut changed_unopened_row = false;
    for (i, x) in lde_gen.shifted_powers(F::GENERATOR).take(size).enumerate() {
        let v: Vec<F> = domains
            .iter()
            .map(|d| d.vanishing_poly_at_point(x))
            .collect();
        let row = i.reverse_bits() >> (usize::BITS - size.ilog2());
        for (query, position) in query_points.iter().zip(&mut queries) {
            if *query == X::from(x) {
                *position = Some(row);
            }
        }
        let mut masked_recombined = [F::ZERO; REAL];
        let mut raw_recombined = [F::ZERO; REAL];
        for (j, m) in masked.iter().enumerate() {
            let data = m.row_slice(row).unwrap();
            assert_eq!(data.len(), REAL + 8);
            let lagrange = c[j]
                * v.iter()
                    .enumerate()
                    .filter(|&(k, _)| k != j)
                    .map(|(_, v)| *v)
                    .product::<F>();
            let mut coupled = data.to_vec();
            for k in 0..REAL {
                let q = quotient_grid[j][k][i];
                let shift = v[j] * delta_grid[k][j][i] - q;
                masked_recombined[k] += lagrange * data[k];
                raw_recombined[k] += lagrange * q;
                coupled[k] += shift;
                for (column, &b) in coupled[REAL..].iter_mut().zip(&weights[k]) {
                    *column -= b * shift;
                }
                changed_unopened_row |= shift != F::ZERO;
            }
            assert_eq!(eval(&data, alpha), eval(&coupled, alpha));
            if opened.contains(&x.into()) {
                assert_eq!(&*data, coupled.as_slice());
            }
            transported[j].values[row * m.width()..(row + 1) * m.width()].copy_from_slice(&coupled);
        }
        assert_eq!(masked_recombined, raw_recombined);
    }
    assert!(changed_unopened_row);
    let queries: Vec<_> = queries.into_iter().map(Option::unwrap).collect();
    assert_eq!(queries.len(), security.fri_num_queries);

    // Open both committed matrix batches through the real hiding FRI. Fixed
    // verifier coins isolate the algebraic messages from the salted hash labels.
    let mut scalars = alpha.as_basis_coefficients_slice().to_vec();
    for _ in 0..size.ilog2() {
        let fold: X = rng.random();
        scalars.extend_from_slice(fold.as_basis_coefficients_slice());
    }
    let coins = PublicCoins {
        scalars: Arc::new(scalars),
        queries: Arc::new(queries),
        next_scalar: 0,
        next_query: 0,
        log_rows: size.ilog2() as usize,
    };
    let trace_weights = column_weights(alpha, 17);
    let (randomization, [real_trace, simulated_trace]) = super::trace::matrices(
        config.pcs(),
        LOG_H,
        coins.log_rows,
        z,
        &query_points,
        &trace_weights,
        &mut rng,
    );
    let open = |trace, quotients| {
        let batches = [vec![randomization.clone()], vec![trace], quotients];
        let (caps, data): (Vec<_>, Vec<_>) = batches
            .into_iter()
            .map(|ldes| {
                <Pcs as UnivariateStarkPcs<X, PublicCoins>>::commit_ldes(config.pcs(), ldes)
                    .unwrap()
            })
            .unzip();
        let g = F::two_adic_generator(LOG_H);
        let points = [vec![vec![z]], vec![vec![z, z * g]], vec![vec![z]; CHUNKS]];
        let requests = data
            .iter()
            .zip(&points)
            .map(|(batch, p)| (batch, p.clone()).into())
            .collect();
        let (values, proof) = <Pcs as UnivariateStarkPcs<X, PublicCoins>>::open_with_preprocessing(
            config.pcs(),
            requests,
            &mut coins.clone(),
            None,
        )
        .unwrap();
        let main = Domain::new(F::ONE, LOG_H + 1).unwrap();
        let domains = [
            vec![main],
            vec![main],
            domains
                .iter()
                .map(|d| Domain::new(d.shift(), LOG_H + 1).unwrap())
                .collect(),
        ];
        let claims = caps
            .into_iter()
            .zip(domains)
            .zip(points)
            .zip(&values)
            .map(|(((cap, domains), points), values)| {
                let matrices = domains
                    .into_iter()
                    .zip(points)
                    .zip(values)
                    .map(|((domain, points), opened)| {
                        (
                            domain,
                            points
                                .into_iter()
                                .zip(opened.iter().cloned())
                                .collect::<Vec<_>>(),
                        )
                    })
                    .collect::<Vec<_>>();
                (cap, matrices).into()
            })
            .collect();
        <Pcs as UnivariateStarkPcs<X, PublicCoins>>::verify_with_preprocessing(
            config.pcs(),
            claims,
            &proof,
            &mut coins.clone(),
            None,
        )
        .unwrap();
        (values, proof)
    };
    let (honest, (random_values, first)) = open(real_trace, masked);
    let (simulated, (coupled_random, second)) = open(simulated_trace, transported);
    assert_eq!(honest, simulated);
    assert_eq!(random_values, coupled_random);
    assert_eq!(first.final_poly, second.final_poly);
    assert_eq!(first.batch_pow_witness, second.batch_pow_witness);
    assert_eq!(first.query_pow_witness, second.query_pow_witness);
    assert_eq!(first.commit_pow_witnesses, second.commit_pow_witnesses);
    assert_eq!(first.input_openings.len(), second.input_openings.len());
    for (a, b) in first.input_openings.iter().zip(&second.input_openings) {
        assert_eq!(a.opened_values, b.opened_values);
    }
    assert_eq!(
        first.commit_phase_openings.len(),
        second.commit_phase_openings.len()
    );
    for (a, b) in first
        .commit_phase_openings
        .iter()
        .zip(&second.commit_phase_openings)
    {
        assert_eq!(a.sibling_values, b.sibling_values);
    }
}
