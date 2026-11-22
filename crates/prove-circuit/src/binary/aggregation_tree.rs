//! Fixed-size statement binding for a balanced aggregation tree.
//! These gadgets hash statements; callers must also constrain proof verification.
use anyhow::{Result, ensure};
use p3_circuit::{CircuitBuilder, ExprId};
use serde::{Deserialize, Serialize};

use super::{
    MAX_CHILDREN,
    relation::{AggregatePublic, ClientPublic, F, PUBLIC_BYTES},
    tree::{Hash, keccak},
};

pub mod cyclic;
pub mod terminal;

/// Dispatch exclusively on the independently trusted key metadata.
pub enum RootVerifier {
    Cyclic(cyclic::CyclicVerifier),
    Terminal(terminal::TerminalVerifier),
}

impl RootVerifier {
    pub fn from_trusted(key: &[u8], trust: &cyclic::TrustedVerifier) -> Result<Self> {
        match trust.protocol.as_str() {
            cyclic::PROTOCOL => Ok(Self::Cyclic(cyclic::CyclicVerifier::from_bytes(
                key,
                &trust.verifier_digest,
                &trust.identity,
            )?)),
            terminal::PROTOCOL
            | terminal::SHARED_PROTOCOL
            | terminal::FOLD4_PROTOCOL
            | terminal::MIDPOINT_PROTOCOL
            | terminal::MIDPOINT_COMPARISON_PROTOCOL => {
                Ok(Self::Terminal(terminal::TerminalVerifier::load(
                    key,
                    &trust.verifier_digest,
                    &trust.identity,
                    &trust.protocol,
                )?))
            }
            _ => anyhow::bail!("unsupported trusted root protocol"),
        }
    }

    pub fn verify_statement(&self, proof: &[u8], expected: &TreeStatement) -> Result<()> {
        match self {
            Self::Cyclic(v) => v.verify_statement(proof, expected),
            Self::Terminal(v) => v.verify_statement(proof, expected),
        }
    }
}

const LEAF_DOMAIN: &[u8] = b"IMT-AGG-LEAF-V3";
const NODE_DOMAIN: &[u8] = b"IMT-AGG-NODE-V2";
pub const STATEMENT_BYTES: usize = 33;

pub struct TreeProof {
    pub proof: Vec<u8>,
    pub public: AggregatePublic,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeStatement {
    pub digest: Hash,
    pub count: u8,
}

#[derive(Clone, Copy)]
pub struct TreeTarget {
    pub digest: [ExprId; 32],
    pub count: ExprId,
}

impl TreeStatement {
    pub fn leaf(public: &ClientPublic) -> Self {
        let mut message = LEAF_DOMAIN.to_vec();
        message.extend(public.bytes());
        Self {
            digest: keccak(&message),
            count: 1,
        }
    }

    pub fn merge(left: &Self, right: &Self) -> Result<Self> {
        ensure!(
            left.count == right.count
                && left.count.is_power_of_two()
                && usize::from(left.count) <= MAX_CHILDREN / 2,
            "merge requires equal power-of-two counts, each at most 32"
        );
        Self::merge_ordered(left, right)
    }

    /// In an ordered list the left subtree is full, with at most as many
    /// real leaves in the right subtree. A single trailing leaf stays a leaf.
    pub fn merge_ordered(left: &Self, right: &Self) -> Result<Self> {
        ensure!(
            left.count.is_power_of_two()
                && usize::from(left.count) <= MAX_CHILDREN / 2
                && (1..=left.count).contains(&right.count),
            "invalid ordered subtree sizes"
        );
        let mut message = NODE_DOMAIN.to_vec();
        message.extend(left.digest);
        message.push(left.count);
        message.extend(right.digest);
        message.push(right.count);
        Ok(Self {
            digest: keccak(&message),
            count: left.count + right.count,
        })
    }

    pub fn from_public(public: &AggregatePublic) -> Result<Self> {
        let count = public.children.len();
        ensure!(
            count.is_power_of_two() && count <= MAX_CHILDREN,
            "tree requires a power-of-two count in 1..=64"
        );
        Self::from_ordered_children(&public.children)
    }

    pub fn from_ordered_children(children: &[ClientPublic]) -> Result<Self> {
        ensure!(
            (1..=MAX_CHILDREN).contains(&children.len()),
            "expected 1..=64 children"
        );
        if let [child] = children {
            return Ok(Self::leaf(child));
        }
        let (left, right) = children.split_at(children.len().next_power_of_two() / 2);
        Self::merge_ordered(
            &Self::from_ordered_children(left)?,
            &Self::from_ordered_children(right)?,
        )
    }

    /// Ordered batch digest followed by its unsigned one-byte leaf count.
    pub fn bytes(&self) -> [u8; STATEMENT_BYTES] {
        let mut bytes = [0; STATEMENT_BYTES];
        bytes[..32].copy_from_slice(&self.digest);
        bytes[32] = self.count;
        bytes
    }

    pub fn fields(&self) -> [F; STATEMENT_BYTES] {
        self.bytes().map(|byte| F::new(u64::from(byte)))
    }
}

impl TreeTarget {
    pub fn leaf(b: &mut CircuitBuilder<F>, public: [ExprId; PUBLIC_BYTES]) -> Result<Self> {
        let mut message = domain(b, LEAF_DOMAIN);
        message.extend(public);
        Ok(Self {
            digest: b.native_keccak256_bytes(&message)?,
            count: b.define_const(F::new(1)),
        })
    }

    pub fn merge(b: &mut CircuitBuilder<F>, left: Self, right: Self) -> Result<Self> {
        b.connect(left.count, right.count);
        let bits = b.binary_decompose_coordinates(left.count, MAX_CHILDREN.ilog2() as usize)?;
        let mut selected = ExprId::ZERO;
        let mut count = ExprId::ZERO;
        for (i, &bit) in bits.iter().enumerate() {
            // XOR parity alone would accept 3, 5, ... selected bits.
            for &earlier in &bits[..i] {
                let both = b.mul(bit, earlier);
                b.connect(both, ExprId::ZERO);
            }
            selected = b.add(selected, bit);
            let weight = b.define_const(F::new(1 << (i + 1)));
            count = b.mul_add(bit, weight, count);
        }
        let one = b.define_const(F::new(1));
        b.connect(selected, one);
        Ok(Self {
            digest: Self::merge_digest(b, left, right)?,
            count,
        })
    }

    fn merge_digest(b: &mut CircuitBuilder<F>, left: Self, right: Self) -> Result<[ExprId; 32]> {
        let mut message = domain(b, NODE_DOMAIN);
        message.extend(left.digest);
        message.push(left.count);
        message.extend(right.digest);
        message.push(right.count);
        Ok(b.native_keccak256_bytes(&message)?)
    }

    pub fn connect(self, b: &mut CircuitBuilder<F>, expected: [ExprId; STATEMENT_BYTES]) {
        for (actual, expected) in self.digest.into_iter().chain([self.count]).zip(expected) {
            b.connect(actual, expected);
        }
    }
}

fn domain(b: &mut CircuitBuilder<F>, bytes: &[u8]) -> Vec<ExprId> {
    bytes
        .iter()
        .map(|&byte| b.define_const(F::new(u64::from(byte))))
        .collect()
}

#[cfg(test)]
mod tests;
