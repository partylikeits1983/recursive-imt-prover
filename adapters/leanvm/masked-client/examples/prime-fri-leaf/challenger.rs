//! Observe the challenges drawn by Plonky3's verifier while leaving its transcript intact.
use std::sync::Arc;

use p3_baby_bear::BabyBear;
use p3_challenger::{CanObserve, CanSample, CanSampleBits, FieldChallenger, GrindingChallenger};
use p3_field::BasedVectorSpace;

use super::{Challenge, InnerChallenger, trace_openings::VerifierHashes};

#[derive(Clone)]
pub struct Challenger {
    pub inner: InnerChallenger,
    pub audit: Option<Arc<VerifierHashes>>,
}

impl<T> CanObserve<T> for Challenger
where
    InnerChallenger: CanObserve<T>,
{
    fn observe(&mut self, value: T) {
        self.inner.observe(value);
    }
    fn observe_slice(&mut self, values: &[T])
    where
        T: Clone,
    {
        self.inner.observe_slice(values);
    }
}

impl CanSample<BabyBear> for Challenger {
    fn sample(&mut self) -> BabyBear {
        let value = self.inner.sample();
        if let Some(audit) = &self.audit {
            audit.samples.lock().unwrap().push(value);
        }
        value
    }
}

impl CanSample<Challenge> for Challenger {
    fn sample(&mut self) -> Challenge {
        Challenge::from_basis_coefficients_fn(|_| -> BabyBear { self.sample() })
    }
}

impl CanSampleBits<usize> for Challenger {
    fn sample_bits(&mut self, bits: usize) -> usize {
        let index = self.inner.sample_bits(bits);
        if let Some(audit) = &self.audit {
            audit.indices.lock().unwrap().push(index);
        }
        index
    }
}
impl GrindingChallenger for Challenger {
    type Witness = BabyBear;
    fn grind(&mut self, bits: usize) -> BabyBear {
        self.inner.grind(bits)
    }
    fn check_witness(&mut self, bits: usize, value: BabyBear) -> bool {
        self.inner.check_witness(bits, value)
    }
}
impl FieldChallenger<BabyBear> for Challenger {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TaggedKeccak;
    use p3_field::PrimeCharacteristicRing;

    #[test]
    fn sample_recording_preserves_native_transcript() {
        let mut reference = InnerChallenger::from_hasher(
            vec![5],
            TaggedKeccak {
                tag: b"imt/prime-fri/v1/fs",
                audit: None,
            },
        );
        let audit = Arc::new(VerifierHashes::default());
        let mut recording = Challenger {
            inner: reference.clone(),
            audit: Some(audit.clone()),
        };
        for i in 0..64 {
            let message = BabyBear::from_usize(i);
            reference.observe(message);
            recording.observe(message);
            let expected: Challenge = reference.sample();
            let actual: Challenge = recording.sample();
            assert_eq!(actual, expected);
            assert_eq!(reference.sample_bits(16), recording.sample_bits(16));
        }
        assert_eq!(audit.samples.lock().unwrap().len(), 64 * crate::EXTENSION);
        assert_eq!(audit.indices.lock().unwrap().len(), 64);
    }
}
