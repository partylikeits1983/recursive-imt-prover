// Adapted from Plonky3 fe5e46d755b8a7d9069778361e21b33e5978b377.
// Copyright (c) 2022 The Plonky3 Authors. See vendor/p3-multi-stark/LICENSE-{MIT,APACHE}.
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::MaskCoins;
use core::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use itertools::Itertools;
use p3_challenger::{CanObserve, FieldChallenger, GrindingChallenger};
use p3_commit::{
    CommitmentOpening, Mmcs, OpenedValues, OpeningRequest, Pcs, PolynomialSpace, UnivariateStarkPcs,
};
use p3_dft::TwoAdicSubgroupDft;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{ExtensionField, PrimeField64, TwoAdicField, batch_multiplicative_inverse};
use p3_matrix::Matrix;
use p3_matrix::bitrev::{BitReversalPerm, BitReversibleMatrix};
use p3_matrix::dense::{DenseMatrix, RowMajorMatrix, RowMajorMatrixCow};
use p3_matrix::horizontally_truncated::HorizontallyTruncated;
use p3_matrix::row_index_mapped::RowIndexMappedView;
use p3_util::log2_strict_usize;
use rand::distr::{Distribution, StandardUniform};

use rand::RngExt;

use tracing::info_span;

use p3_fri::verifier::FriError;
use p3_fri::{BatchMultiOpening, FriParameters, FriProof, FriProverError, TwoAdicFriPcs};

/// A hiding commitment cannot safely support the requested disclosure budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HidingFriProverError {
    /// The inner FRI parameters cannot fold every committed input.
    #[error(transparent)]
    Fri(#[from] FriProverError),
    /// Too few independent random codewords for the challenge extension.
    #[error("hiding FRI requires {required} random codewords, got {got}")]
    InsufficientRandomCodewords { required: usize, got: usize },
    /// The requested disclosure count does not fit the budget counter.
    #[error("hiding budget arithmetic overflow")]
    BudgetOverflow,
    /// The mask cannot cover all requested field evaluations and FRI queries.
    #[error(
        "insufficient hiding budget: {mask_height} mask values, {num_queries} queries, {num_opening_points} opening points, extension degree {extension_degree}"
    )]
    HidingBudgetExceeded {
        mask_height: usize,
        num_queries: usize,
        num_opening_points: usize,
        extension_degree: usize,
    },
}

/// A hiding FRI PCS. Both MMCSs must also be hiding; this is not enforced at compile time so it's
/// the user's responsibility to configure.
///
/// Each masking pass consumes fresh entropy without a seed expansion step.
///
/// # Hiding requires a large enough trace relative to the query budget
///
/// [`Self::commit`] masks each committed column with `N` uniform base-field values, where `N`
/// is the trace height. The commitment and opening entry points enforce the conservative budget
///
/// ```text
/// N >= 2 * (num_queries + Challenge::DIMENSION * number_of_opening_points)
/// ```
///
/// following the Lagrange quotient masking bound in Section 4.2 of
/// <https://eprint.iacr.org/2024/1037>. This counts every supplied point, including translated or
/// repeated points, conservatively. Commitments reserve at least one opening point; opening and
/// verification check the actual number. Public preprocessing uses the same size bound because
/// the generic verifier does not receive a trusted preprocessing index.
///
/// Private prover data may be opened only once, including across clones. Recommit with fresh
/// randomness for another proof. This restriction does not apply to public preprocessing.
/// Prover data must be used with the same random-codeword count and blowup as its commitment.
/// At least `Challenge::DIMENSION` random codewords are required to mask extension-field batching.
/// These checks do not replace the hiding-MMCS and unpredictable-seeding requirements above,
/// or the STARK protocol's randomization polynomial and out-of-domain challenge sampling.
#[derive(Clone, Debug)]
pub struct HidingFriPcs<Val, Dft, InputMmcs, FriMmcs> {
    inner: TwoAdicFriPcs<Val, Dft, InputMmcs, FriMmcs>,
    num_random_codewords: usize,
    dft: Dft,
    mmcs: InputMmcs,
    fri: FriParameters<FriMmcs>,
}

/// Prover data whose private masks can be used in only one opening proof.
/// Clones share the consumed flag; public preprocessing remains reusable.
#[derive(Clone, Debug)]
pub struct HidingFriPcsProverData<T> {
    inner: T,
    preprocessed: bool,
    num_random_codewords: usize,
    log_blowup: usize,
    opened: Arc<AtomicBool>,
}

impl<T> HidingFriPcsProverData<T> {
    fn new(inner: T, preprocessed: bool, num_random_codewords: usize, log_blowup: usize) -> Self {
        Self {
            inner,
            preprocessed,
            num_random_codewords,
            log_blowup,
            opened: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl<Val, Dft: Clone, InputMmcs: Clone, FriMmcs: Clone> HidingFriPcs<Val, Dft, InputMmcs, FriMmcs> {
    pub fn new(
        dft: Dft,
        mmcs: InputMmcs,
        fri: FriParameters<FriMmcs>,
        num_random_codewords: usize,
    ) -> Self {
        Self {
            inner: TwoAdicFriPcs::new(dft.clone(), mmcs.clone(), fri.clone()),
            dft,
            mmcs,
            fri,
            num_random_codewords,
        }
    }
}

impl<Val, Dft, InputMmcs, FriMmcs> HidingFriPcs<Val, Dft, InputMmcs, FriMmcs> {
    fn hiding_budget(&self, extension_degree: usize, num_points: usize) -> Option<usize> {
        extension_degree
            .checked_mul(num_points.max(1))?
            .checked_add(self.fri.num_queries)?
            .checked_mul(2)
    }

    fn check_hiding_budget(
        &self,
        mask_height: usize,
        extension_degree: usize,
        num_points: usize,
    ) -> Result<(), HidingFriProverError> {
        if self.num_random_codewords < extension_degree {
            return Err(HidingFriProverError::InsufficientRandomCodewords {
                required: extension_degree,
                got: self.num_random_codewords,
            });
        }
        let required = self
            .hiding_budget(extension_degree, num_points)
            .ok_or(HidingFriProverError::BudgetOverflow)?;
        if required > mask_height {
            return Err(HidingFriProverError::HidingBudgetExceeded {
                mask_height,
                num_queries: self.fri.num_queries,
                num_opening_points: num_points,
                extension_degree,
            });
        }
        Ok(())
    }

    fn lde_mask_height(&self, height: usize) -> usize {
        height
            .checked_shr(u32::try_from(self.fri.log_blowup).unwrap_or(u32::MAX))
            .unwrap_or(0)
            / 2
    }

    fn assert_prover_data_config<T>(&self, prover_data: &HidingFriPcsProverData<T>) {
        assert_eq!(
            prover_data.num_random_codewords, self.num_random_codewords,
            "hiding prover data random-codeword count does not match PCS configuration"
        );
        assert_eq!(
            prover_data.log_blowup, self.fri.log_blowup,
            "hiding prover data blowup does not match PCS configuration"
        );
    }
}

impl<Val, Dft, InputMmcs, FriMmcs, Challenge, Challenger> Pcs<Challenge, Challenger>
    for HidingFriPcs<Val, Dft, InputMmcs, FriMmcs>
where
    Val: TwoAdicField + PrimeField64,
    StandardUniform: Distribution<Val>,
    Dft: TwoAdicSubgroupDft<Val> + Sync,
    InputMmcs: Mmcs<Val, MultiProof: Sync, Error: Sync>,
    FriMmcs: Mmcs<Challenge>,
    Challenge: TwoAdicField + ExtensionField<Val>,
    Challenger:
        FieldChallenger<Val> + CanObserve<FriMmcs::Commitment> + GrindingChallenger<Witness = Val>,
{
    type Domain = TwoAdicMultiplicativeCoset<Val>;
    type Commitment = InputMmcs::Commitment;
    type ProverData = HidingFriPcsProverData<InputMmcs::ProverData<RowMajorMatrix<Val>>>;

    /// The first item contains the openings of the random polynomials added by this wrapper.
    /// The second item is the usual FRI proof.
    type Proof = (
        OpenedValues<Challenge>,
        FriProof<Challenge, FriMmcs, Val, Vec<BatchMultiOpening<Val, InputMmcs>>>,
    );

    type Error = FriError<FriMmcs::Error, InputMmcs::Error>;
    type ProverError = HidingFriProverError;

    fn natural_domain_for_degree(&self, degree: usize) -> Self::Domain {
        <TwoAdicFriPcs<Val, Dft, InputMmcs, FriMmcs> as Pcs<Challenge, Challenger>>::natural_domain_for_degree(
            &self.inner, degree)
    }

    fn commit(
        &self,
        evaluations: impl IntoIterator<Item = (Self::Domain, RowMajorMatrix<Val>)>,
    ) -> Result<(Self::Commitment, Self::ProverData), Self::ProverError> {
        let evaluations: Vec<_> = evaluations.into_iter().collect();
        for (_, mat) in &evaluations {
            self.check_hiding_budget(mat.height(), Challenge::DIMENSION, 1)?;
        }
        let mut rng = MaskCoins::new();
        let randomized_evaluations: Vec<(Self::Domain, RowMajorMatrix<Val>)> =
            info_span!("randomize polys").in_scope(|| {
                evaluations
                    .into_iter()
                    .map(|(domain, mat)| {
                        let mat_width = mat.width();
                        // Let `w` and `h` be the width and height of the original matrix. The randomized matrix should have height `2h` and width `w + num_random_codewords`.
                        // To generate it, we add `w + 2 * num_random_codewords` columns to the original matrix, then reshape it by setting the width to `w + num_random_codewords`.
                        // All columns are added on the right hand side so, after reshaping, this has the net effect of adding `num_random_codewords` random columns on the right and interleaving the original trace with random rows.

                        let mut random_evaluation = mat
                            .with_random_cols(mat_width + 2 * self.num_random_codewords, &mut rng);
                        random_evaluation.width = mat_width + self.num_random_codewords;

                        (domain, random_evaluation)
                    })
                    .collect()
            });

        let (commitment, data) =
            Pcs::<Challenge, Challenger>::commit(&self.inner, randomized_evaluations)?;
        Ok((
            commitment,
            HidingFriPcsProverData::new(
                data,
                false,
                self.num_random_codewords,
                self.fri.log_blowup,
            ),
        ))
    }

    fn open(
        &self,
        // For each round,
        rounds: Vec<OpeningRequest<'_, Self::ProverData, Challenge>>,
        challenger: &mut Challenger,
    ) -> Result<(OpenedValues<Challenge>, Self::Proof), Self::ProverError> {
        self.open_with_preprocessing(rounds, challenger, None)
    }

    fn verify(
        &self,
        rounds: Vec<CommitmentOpening<Challenge, Self::Commitment, Self::Domain>>,
        proof: &Self::Proof,
        challenger: &mut Challenger,
    ) -> Result<(), Self::Error> {
        self.verify_with_preprocessing(rounds, proof, challenger, None)
    }
}

impl<Val, Dft, InputMmcs, FriMmcs, Challenge, Challenger> UnivariateStarkPcs<Challenge, Challenger>
    for HidingFriPcs<Val, Dft, InputMmcs, FriMmcs>
where
    Val: TwoAdicField + PrimeField64,
    StandardUniform: Distribution<Val>,
    Dft: TwoAdicSubgroupDft<Val> + Sync,
    InputMmcs: Mmcs<Val, MultiProof: Sync, Error: Sync>,
    FriMmcs: Mmcs<Challenge>,
    Challenge: TwoAdicField + ExtensionField<Val>,
    Challenger:
        FieldChallenger<Val> + CanObserve<FriMmcs::Commitment> + GrindingChallenger<Witness = Val>,
{
    type EvaluationsOnDomain<'a> =
        HorizontallyTruncated<Val, RowIndexMappedView<BitReversalPerm, RowMajorMatrixCow<'a, Val>>>;

    const ZK: bool = true;

    fn verify_with_preprocessing(
        &self,
        rounds: Vec<CommitmentOpening<Challenge, Self::Commitment, Self::Domain>>,
        proof: &Self::Proof,
        challenger: &mut Challenger,
        preprocessed_commitment: Option<usize>,
    ) -> Result<(), Self::Error> {
        // The wire format is identical. Keep proof acceptance in the pinned
        // upstream verifier, including all shape and disclosure-budget checks.
        let verifier = p3_fri::HidingFriPcs::new(
            self.dft.clone(),
            self.mmcs.clone(),
            self.fri.clone(),
            self.num_random_codewords,
            MaskCoins::new(),
        );
        verifier.verify_with_preprocessing(rounds, proof, challenger, preprocessed_commitment)
    }

    fn log_max_trace_height(&self) -> usize {
        <TwoAdicFriPcs<Val, Dft, InputMmcs, FriMmcs> as UnivariateStarkPcs<Challenge, Challenger>>::log_max_trace_height(
            &self.inner)
    }

    fn log_min_trace_height(&self) -> usize {
        // Hiding only adds randomness rows, so the bound is the wrapped scheme's.
        <TwoAdicFriPcs<Val, Dft, InputMmcs, FriMmcs> as UnivariateStarkPcs<Challenge, Challenger>>::log_min_trace_height(
            &self.inner)
    }

    fn commit_preprocessing(
        &self,
        evaluations: impl IntoIterator<Item = (Self::Domain, RowMajorMatrix<Val>)>,
    ) -> Result<(Self::Commitment, Self::ProverData), Self::ProverError> {
        let evaluations: Vec<_> = evaluations.into_iter().collect();
        for (_, mat) in &evaluations {
            self.check_hiding_budget(mat.height(), Challenge::DIMENSION, 1)?;
        }
        // Pad values with zero columns instead of random columns.
        let padded_evals = evaluations
            .into_iter()
            .map(|(domain, mat)| {
                let mat_width = mat.width();
                // Let `w` and `h` be the width and height of the original matrix. The padded matrix should have height `2h` and width `w`.
                // To generate it, we add `w` zero columns to the original matrix, then reshape it by setting the width to `w`.
                // All columns are added on the right hand side so, after reshaping, this has the net effect of adding interleaving the original trace with zero rows.
                let mut padded_evaluation = mat.with_zero_cols(mat_width);
                padded_evaluation.width = mat_width;
                (domain, padded_evaluation)
            })
            .collect::<Vec<_>>();

        let (commitment, data) = Pcs::<Challenge, Challenger>::commit(&self.inner, padded_evals)?;
        Ok((
            commitment,
            HidingFriPcsProverData::new(data, true, self.num_random_codewords, self.fri.log_blowup),
        ))
    }

    /// Get the quotient polynomial LDEs. We first decompose the quotient polynomial into
    /// `num_chunks` many smaller polynomials each of degree `degree / num_chunks`.
    /// These quotient polynomials are then randomized as explained in Section 4.2 of
    /// <https://eprint.iacr.org/2024/1037.pdf>.
    ///
    /// ### Arguments
    /// - `quotient_domain` the domain of the quotient polynomial.
    /// - `quotient_evaluations` the evaluations of the quotient polynomial over the domain. This should be in
    ///   standard (not bit-reversed) order.
    /// - `num_chunks` the number of smaller polynomials to decompose the quotient polynomial into.
    ///
    /// # Panics
    /// This function panics if `num_chunks` is either `0` or `1`. The first case makes no logical
    /// sense and in the second case, the resulting commitment would not be hiding.
    fn get_quotient_ldes(
        &self,
        evaluations: impl IntoIterator<Item = (Self::Domain, RowMajorMatrix<Val>)>,
        num_chunks: usize,
    ) -> Result<Vec<RowMajorMatrix<Val>>, Self::ProverError> {
        assert!(
            num_chunks > 1,
            "num_chunks must be > 1 to preserve hiding (got {num_chunks})"
        );
        let (domains, evaluations): (Vec<_>, Vec<_>) = evaluations.into_iter().unzip();
        for mat in &evaluations {
            self.check_hiding_budget(mat.height(), Challenge::DIMENSION, 1)?;
        }
        let cis = get_zp_cis(&domains);
        let last_chunk = num_chunks - 1;
        let last_chunk_ci_inv = cis[last_chunk].inverse();
        let mul_coeffs = (0..last_chunk)
            .map(|i| cis[i] * last_chunk_ci_inv)
            .collect_vec();

        let mut rng = MaskCoins::new();
        let randomized_evaluations: Vec<RowMajorMatrix<Val>> = evaluations
            .into_iter()
            .map(|mat| mat.with_random_cols(self.num_random_codewords, &mut rng))
            .collect();
        // Add random values to the LDE evaluations as described in https://eprint.iacr.org/2024/1037.pdf.
        // If we have `d` chunks, let q'_i(X) = q_i(X) + v_H_i(X) * t_i(X) where t(X) is random, for 1 <= i < d.
        // q'_d(X) = q_d(X) - v_H_d(X) c_i \sum t_i(X) where c_i is a Lagrange normalization constant.
        let h = randomized_evaluations[0].height();
        let w = randomized_evaluations[0].width();
        let mut all_random_values = (0..(randomized_evaluations.len() - 1) * h * w)
            .map(|_| rng.random())
            .chain(core::iter::repeat_n(Val::ZERO, h * w))
            .collect::<Vec<_>>();

        // Set the random values for the final chunk accordingly
        for j in 0..last_chunk {
            let mul_coeff = mul_coeffs[j];
            for k in 0..h * w {
                let t = all_random_values[j * h * w + k] * mul_coeff;
                all_random_values[last_chunk * h * w + k] -= t;
            }
        }

        Ok(domains
            .into_iter()
            .zip(randomized_evaluations)
            .enumerate()
            .map(|(i, (domain, evals))| {
                assert_eq!(domain.size(), evals.height());
                let shift = Val::GENERATOR / domain.shift();
                let random_values = &all_random_values[i * h * w..(i + 1) * h * w];

                // The quotient chunk and its mask are both extended onto the same coset, and the
                // DFT is linear, so they share a single forward transform. Recovering the chunk's
                // coefficients with `shift.inverse()` scales coefficient `j` by `shift^j`, placing
                // them on the coset exactly as `coset_lde_batch(evals, log_blowup + 1, shift)` would.
                //
                // Why the coset LDE's own coefficient hook cannot host this:
                //
                // - That hook runs before the buffer is zero-extended, so the mask's upper half
                //   has no room.
                // - The coset scaling applied afterwards would scale the mask by `shift^j` too.
                let mut lde_coeffs = self.dft.coset_idft_batch(evals, shift.inverse()).values;
                lde_coeffs.resize((h * w) << (self.fri.log_blowup + 1), Val::ZERO);

                // Add in the coefficients of `v_H(X) * r(X)`, where:
                // - `v_H` is the coset vanishing polynomial, here equal to (GENERATOR * X / domain.shift)^n - 1,
                // - and `r` is a random polynomial.
                // These are already coset-adjusted, so they are not scaled by `shift^j`.
                let p = shift.exp_u64(h as u64);
                Val::GENERATOR
                    .powers()
                    .take(h)
                    .enumerate()
                    .for_each(|(i, p_i)| {
                        for j in 0..w {
                            let mul_coeff = p_i * random_values[i * w + j];
                            lde_coeffs[i * w + j] -= mul_coeff;
                            lde_coeffs[(h + i) * w + j] += p * mul_coeff;
                        }
                    });

                // Commit to the bit-reversed LDE.
                self.dft
                    .dft_batch(DenseMatrix::new(lde_coeffs, w))
                    .bit_reverse_rows()
                    .to_row_major_matrix()
            })
            .collect())
    }

    /// The LDEs must contain fresh masks, as produced by [`Self::get_quotient_ldes`].
    /// Recommitting copies of the same masked LDEs does not refresh their hiding budget.
    fn commit_ldes(
        &self,
        ldes: Vec<RowMajorMatrix<Val>>,
    ) -> Result<(Self::Commitment, Self::ProverData), Self::ProverError> {
        for lde in &ldes {
            self.check_hiding_budget(self.lde_mask_height(lde.height()), Challenge::DIMENSION, 1)?;
        }
        let (commitment, data) =
            UnivariateStarkPcs::<Challenge, Challenger>::commit_ldes(&self.inner, ldes)?;
        Ok((
            commitment,
            HidingFriPcsProverData::new(
                data,
                false,
                self.num_random_codewords,
                self.fri.log_blowup,
            ),
        ))
    }

    fn get_evaluations_on_domain<'a>(
        &self,
        prover_data: &'a Self::ProverData,
        idx: usize,
        domain: Self::Domain,
    ) -> Self::EvaluationsOnDomain<'a> {
        self.assert_prover_data_config(prover_data);
        let inner_evals =
            <TwoAdicFriPcs<Val, Dft, InputMmcs, FriMmcs> as UnivariateStarkPcs<
                Challenge,
                Challenger,
            >>::get_evaluations_on_domain(&self.inner, &prover_data.inner, idx, domain);
        let inner_width = inner_evals.width();
        // Truncate off the columns representing random codewords we added in `commit` above.
        // The unwrap is safe as inner_width - self.num_random_codewords <= inner_width.
        HorizontallyTruncated::new(inner_evals, inner_width - self.num_random_codewords).unwrap()
    }

    fn get_evaluations_on_domain_no_random<'a>(
        &self,
        prover_data: &'a Self::ProverData,
        idx: usize,
        domain: Self::Domain,
    ) -> Self::EvaluationsOnDomain<'a> {
        self.assert_prover_data_config(prover_data);
        let inner_evals =
            <TwoAdicFriPcs<Val, Dft, InputMmcs, FriMmcs> as UnivariateStarkPcs<
                Challenge,
                Challenger,
            >>::get_evaluations_on_domain(&self.inner, &prover_data.inner, idx, domain);
        let inner_width = inner_evals.width();

        HorizontallyTruncated::new(inner_evals, inner_width).unwrap()
    }

    fn open_with_preprocessing(
        &self,
        // For each round,
        rounds: Vec<OpeningRequest<'_, Self::ProverData, Challenge>>,
        challenger: &mut Challenger,
        preprocessed_commitment: Option<usize>,
    ) -> Result<(OpenedValues<Challenge>, Self::Proof), Self::ProverError> {
        for (round_idx, round) in rounds.iter().enumerate() {
            self.assert_prover_data_config(round.prover_data);
            assert_eq!(
                round.prover_data.preprocessed,
                preprocessed_commitment == Some(round_idx),
                "preprocessing index must identify public preprocessing data"
            );
            let matrices = self.mmcs.get_matrices(&round.prover_data.inner);
            assert_eq!(matrices.len(), round.points.len());
            for (matrix, points) in matrices.iter().zip(&round.points) {
                validate_input_height(&self.fri, log2_strict_usize(matrix.height()))?;
                self.check_hiding_budget(
                    self.lde_mask_height(matrix.height()),
                    Challenge::DIMENSION,
                    points.len(),
                )?;
            }
        }
        // Consume before producing any openings. Repeated requests and concurrent calls must
        // not turn a per-proof budget into multiple disclosures of the same mask.
        for round in &rounds {
            if !round.prover_data.preprocessed {
                assert!(
                    !round.prover_data.opened.swap(true, Ordering::Relaxed),
                    "private hiding commitment was already opened; recommit with fresh masks"
                );
            }
        }
        let rounds = rounds
            .into_iter()
            .map(|round| OpeningRequest {
                prover_data: &round.prover_data.inner,
                points: round.points,
            })
            .collect();
        let (mut inner_opened_values, inner_proof) =
            self.inner
                .open_with_preprocessing(rounds, challenger, preprocessed_commitment)?;
        // inner_opened_values includes opened values for the random codewords. Those should be
        // hidden from our caller, so we split them off and store them in the proof.
        let opened_values_rand = inner_opened_values
            .iter_mut()
            .enumerate()
            .map(|(idx, opened_values_for_round)| {
                opened_values_for_round
                    .iter_mut()
                    .map(|opened_values_for_mat| {
                        opened_values_for_mat
                            .iter_mut()
                            .map(|opened_values_for_point| {
                                let num_random_codewords = if preprocessed_commitment == Some(idx) {
                                    0
                                } else {
                                    self.num_random_codewords
                                };
                                let split = opened_values_for_point.len() - num_random_codewords;
                                opened_values_for_point.drain(split..).collect()
                            })
                            .collect()
                    })
                    .collect()
            })
            .collect();

        Ok((inner_opened_values, (opened_values_rand, inner_proof)))
    }

    fn get_opt_randomization_poly_commitment(
        &self,
        ext_trace_domains: impl IntoIterator<Item = Self::Domain>,
    ) -> Result<Option<(Self::Commitment, Self::ProverData)>, Self::ProverError> {
        let ext_trace_domains: Vec<_> = ext_trace_domains.into_iter().collect();
        for domain in &ext_trace_domains {
            self.check_hiding_budget(domain.size() / 2, Challenge::DIMENSION, 1)?;
        }
        let random_input_vals = ext_trace_domains
            .into_iter()
            .map(|domain| {
                let m = DenseMatrix::rand(
                    &mut MaskCoins::new(),
                    domain.size(),
                    self.num_random_codewords + Challenge::DIMENSION,
                );

                (domain, m)
            })
            .collect::<Vec<_>>();

        let r_commit_and_data =
            Pcs::<Challenge, Challenger>::commit(&self.inner, random_input_vals)?;
        Ok(Some((
            r_commit_and_data.0,
            HidingFriPcsProverData::new(
                r_commit_and_data.1,
                false,
                self.num_random_codewords,
                self.fri.log_blowup,
            ),
        )))
    }

    fn build_periodic_lde_table(
        &self,
        periodic_cols: &[Vec<Val>],
        trace_domain: Self::Domain,
        quotient_domain: Self::Domain,
    ) -> p3_commit::PeriodicLdeTable<Val> {
        UnivariateStarkPcs::<Challenge, Challenger>::build_periodic_lde_table(
            &self.inner,
            periodic_cols,
            trace_domain,
            quotient_domain,
        )
    }
}

/// Compute the normalizing constants for the Langrange selectors of the provided domains.
/// See Section 4.2 of <https://eprint.iacr.org/2024/1037.pdf> for more details.
fn get_zp_cis<D: PolynomialSpace>(qc_domains: &[D]) -> Vec<p3_commit::Val<D>> {
    batch_multiplicative_inverse(
        &qc_domains
            .iter()
            .enumerate()
            .map(|(i, domain)| {
                qc_domains
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, other_domain)| {
                        other_domain.vanishing_poly_at_point(domain.first_point())
                    })
                    .product()
            })
            .collect::<Vec<_>>(),
    )
}

fn validate_input_height<M>(
    params: &FriParameters<M>,
    log_input_height: usize,
) -> Result<(), FriProverError> {
    // Constant terminal polynomials support the zero-fold boundary.
    if params.log_final_poly_len == 0 {
        return Ok(());
    }
    let log_final_height = params
        .log_final_poly_len
        .checked_add(params.log_blowup)
        .ok_or(FriProverError::FinalHeightOverflow)?;
    if log_input_height <= log_final_height {
        return Err(FriProverError::InputHeightTooSmall {
            log_input_height,
            log_final_height,
        });
    }
    Ok(())
}
