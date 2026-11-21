//! Hiding FRI and salted MMCS from Plonky3 0.9.0-rc.2 with direct client coins.
//! Algebra, transcript and wire format match the upstream verifier. Only the
//! prover consumes entropy. The private uniform-coin model assumes the client
//! supplies independent entropy through its OS random source.
mod fri;
mod mmcs;

pub use fri::HidingFriPcs;
pub use mmcs::MerkleTreeHidingMmcs;

use rand::{TryCryptoRng, TryRng, rngs::SysRng};
use std::convert::Infallible;

/// Buffer system draws to avoid one system call per field element. Instances
/// have no shared seed, and a process that cannot obtain coins aborts proving.
struct MaskCoins {
    bytes: Box<[u8]>,
    position: usize,
}

impl MaskCoins {
    fn new() -> Self {
        let bytes = vec![0; 32 * 1024].into_boxed_slice();
        Self {
            position: bytes.len(),
            bytes,
        }
    }
}

impl TryRng for MaskCoins {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, mut out: &mut [u8]) -> Result<(), Infallible> {
        while !out.is_empty() {
            if self.position == self.bytes.len() {
                SysRng
                    .try_fill_bytes(&mut self.bytes)
                    .expect("client entropy source failed");
                self.position = 0;
            }
            let size = out.len().min(self.bytes.len() - self.position);
            let (head, tail) = out.split_at_mut(size);
            head.copy_from_slice(&self.bytes[self.position..self.position + size]);
            self.position += size;
            out = tail;
        }
        Ok(())
    }
}

impl TryCryptoRng for MaskCoins {}

#[cfg(test)]
mod tests {
    use super::super::{Challenge, EXTENSION};
    use p3_baby_bear::BabyBear;
    use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, extension::HasFrobenius};

    #[test]
    fn quotient_coordinate_openings_depend_on_the_whole_frobenius_orbit() {
        let theta = Challenge::from_basis_coefficients_fn(|i| BabyBear::from_bool(i == 1));
        // A basis generator, a proper-subfield element, and a base-field element.
        for (z, degree) in [(theta, 8), (theta.square(), 4), (Challenge::TWO, 1)] {
            let orbit: Vec<_> = std::iter::once(z)
                .chain(
                    z.galois_orbit()
                        .into_iter()
                        .skip(1)
                        .take_while(|point| *point != z),
                )
                .collect();
            assert_eq!(orbit.len(), degree);
            let mut minimal = vec![Challenge::ONE];
            for root in &orbit {
                let mut next = vec![Challenge::ZERO; minimal.len() + 1];
                for (i, &coefficient) in minimal.iter().enumerate() {
                    next[i] -= coefficient * *root;
                    next[i + 1] += coefficient;
                }
                minimal = next;
            }
            assert!(minimal.iter().all(|c| c.frobenius() == *c));
            // A quotient difference divisible by the base-field minimal polynomial.
            let difference: Vec<_> = minimal.iter().map(|c| *c * (theta + z)).collect();
            for k in 0..EXTENSION {
                let coordinate = difference.iter().rev().fold(Challenge::ZERO, |acc, c| {
                    let coefficients: &[BabyBear] = c.as_basis_coefficients_slice();
                    acc * z + coefficients[k]
                });
                assert_eq!(coordinate, Challenge::ZERO);
            }
        }
        // X - theta vanishes at theta, but its X coefficient in the first
        // basis coordinate evaluates to theta. Matching only the aggregate
        // value at that one point would miss this disclosure.
        assert_ne!(theta, theta.frobenius());
        let constant = -theta;
        let coordinate: &[BabyBear] = constant.as_basis_coefficients_slice();
        assert_ne!(theta + coordinate[0], Challenge::ZERO);
    }
}
