//! Two authenticated openings of the fixed BabyBear verifier program. This
//! module is installed into the pinned native LeanVM verifier by build.py.
use super::*;

pub const LOG_WORDS: usize = 23;
pub const VARIABLES: usize = 24;
pub const RATE: usize = 5;
pub const PROGRAM_CAP: Digest = Digest([
    0x80, 0xa9, 0x21, 0x05, 0x5a, 0x27, 0x44, 0x83, 0xe5, 0xea, 0xf5, 0xc3, 0x3f, 0xdc, 0x75, 0x63,
    0xad, 0x41, 0x5d, 0xc3, 0xa0, 0x33, 0x99, 0xae, 0xe5, 0x0b, 0x46, 0xc7, 0xbb, 0xab, 0x48, 0x43,
]);

pub struct Evaluation {
    pub point: [E; LOG_WORDS],
    pub value: E,
}

impl Evaluation {
    pub fn padded_point(&self) -> Vec<E> {
        self.point.iter().copied().chain([E::new(0, 0)]).collect()
    }
}

pub fn seed(evaluations: &[Evaluation; 2]) -> (Digest, Digest) {
    let mut statement = Vec::with_capacity(2 * (VARIABLES + 1) * 16);
    for evaluation in evaluations {
        for x in evaluation
            .padded_point()
            .into_iter()
            .chain([evaluation.value])
        {
            statement.extend(x.c0.to_le_bytes());
            statement.extend(x.c1.to_le_bytes());
        }
    }
    (
        hash::keccak_hash(b"IMT/LeanVM/BabyBear/rbr128/fixed-bytecode/24/5/v1"),
        hash::keccak_hash(&statement),
    )
}

/// Both evaluations must be the carried and bus claims from the checked
/// execution, in that order. Neither the cap nor the rate comes from the wire.
pub fn verify(evaluations: &[Evaluation; 2], proof: &Proof) -> Result<(), VerifierError> {
    let (iv, statement) = seed(evaluations);
    let mut transcript = Transcript::with_chain(proof, iv, statement, true, true);
    let cap = transcript.next_scalars(2)?;
    require(
        Digest::from_halves(cap[0], cap[1]) == PROGRAM_CAP,
        VerifierError::BytecodeValue,
    )?;
    let ood = read_ood(&mut transcript, VARIABLES, OOD_GRINDING_BITS)?;
    let mut claims = Vec::<StackClaim>::new();
    for evaluation in evaluations {
        let point = evaluation.padded_point();
        claims.push((Box::new(move |x| eq_eval(&point, x)), evaluation.value));
    }
    claims.push(ood);
    // The shared stacked PCS consumes its 16 map challenges even when the
    // claim set contains no ring switches.
    transcript.grind_check(BATCH_GRINDING_BITS)?;
    transcript.samples(16);
    verify_stacked_opening(&mut transcript, PROGRAM_CAP, VARIABLES, RATE, &claims)?;
    transcript.finish()
}
