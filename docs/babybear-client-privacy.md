# Privacy of the BabyBear IMT record proof

The public statement is an IMT root, an input tag and an output commitment. The client keeps its input and output labels, nonces, shared quantity, leaf index and 32 path siblings private. The aggregator receives a serialized client proof and those three public fields. The real prover uses the hiding Plonky3 PCS and draws its private field masks and salts through the operating system. The statistical analysis models those draws as independent uniform coins. [Record AIR](../adapters/leanvm/masked-client/examples/prime-fri-leaf/record.rs) · [Entropy source](../adapters/leanvm/masked-client/examples/prime-fri-leaf/entropy/mod.rs)

## Executable simulator

The test simulator takes public values and verifier coins. It constructs a proof with the actual AIR, masked polynomial commitments, salted Merkle trees, eight-dimensional BabyBear extension and 52-query FRI. The simulator receives no private record. Its test-only programmable oracle uses the stock serializing Fiat–Shamir challenger, including field-element rejection and refills. A separate verifier replays the finished proof against the frozen oracle table. Changing the statement causes rejection. A verifier using the production Keccak challenger also rejects the simulation. This is the expected distinction between simulation in a programmable random oracle and proving with concrete Keccak. [Simulator and replay](../adapters/leanvm/masked-client/examples/prime-fri-leaf/privacy.rs)

The simulator first draws the verifier's coins, including the eventual query positions. It commits to a masked trace whose real columns are zero on the trace subgroup. It evaluates the AIR numerator divided by the trace vanishing polynomial at every queried base point and every Frobenius conjugate of the out-of-domain point. It interpolates the extension-valued quotient through these points. At most 60 distinct points are needed. It then uses the ordinary chunk masking, opening and folding algorithms. The transcript hash replies are assigned to the actual challenger inputs, consistently for repeated inputs.

A 16-client test made every next public root depend on the previous serialized proof. It used 361 new challenger replies across the shared oracle, produced proofs of 414,950 to 422,886 bytes, and verified all 16 again with the final oracle table frozen. Altering each record's public input caused rejection. This simulation test took 472.71 seconds on two M2 Pro threads during a concurrent aggregation run. Its programmable oracle exists only in the test executable.

```sh
RAYON_NUM_THREADS=2 cargo test --locked --release -p imt-leanvm-masked-client \
  --example prime-fri-leaf record_public_coin_view_can_be_generated_without_a_private_record -- --ignored --nocapture
RAYON_NUM_THREADS=2 cargo test --locked --release -p imt-leanvm-masked-client \
  --example prime-fri-leaf sixteen_adaptive_record_views_share_one_programmed_oracle -- --ignored --nocapture
```

## Why fixing the verifier coins helps

Write F for BabyBear, E for its degree-eight extension, H for the original trace subgroup and g for its generator. Fix the AIR combination challenge, both DEEP points z and g·z, the PCS batching challenge α, the folding challenges and the base query set S. Consider z outside the base field and α nonzero. These are sufficient conditions for the argument below.

1. Each real trace column is its interpolation polynomial plus the vanishing polynomial of H times a uniform base polynomial of degree less than 16,384. The masking values are free on S, g·S and the Frobenius orbits of z and g·z. These points are outside H. Their union has at most 120 elements. Interpolating over that union yields a base-field polynomial whenever the assigned values commute with Frobenius. Thus a translation of each mask can couple an honest trace and the simulator's zero-on-H trace to agree at every one of these points. The translation is a bijection of the uniform mask space.
2. The two traces then give the same AIR quotient at each base query and every conjugate of z. The extension-valued quotient difference is divisible by the base-field minimal polynomial of z. Dividing by that monic polynomial commutes with expansion into the eight basis coordinates. The coordinate polynomials therefore agree at z. This matters because the serialized proof discloses all eight coordinate openings.
3. For quotient chunks j, Plonky3 replaces each raw chunk qⱼ by qⱼ + vⱼrⱼ, where vⱼ vanishes on the chunk domain. Its final mask is a fixed base-linear combination of the preceding masks. At a point outside all chunk domains, the shifts of the first masks needed to equalize the openings are the raw polynomial differences divided by their vanishing factors, with the cancelling sign. The quotient recombination identity gives exactly the required shift of the final mask. On the domain of chunk k, that raw chunk already agrees because it equals the corresponding quotient coordinate there. Its free mask value can satisfy the last-mask constraint. These assignments respect Frobenius and can be interpolated with degree less than the chunk mask height. This is the Lagrange chunk masking argument used by the PCS. [Quotient masks](../adapters/leanvm/masked-client/examples/prime-fri-leaf/entropy/fri.rs) · [Haböck and Al Kindi](https://eprint.iacr.org/2024/1037)
4. In each matrix the PCS batches columns with consecutive powers of α. Eight consecutive nonzero powers span F(α) over F, including for α in a proper subfield of E. Consequently each real column's scalar is a base-linear combination of the weights on the eight appended random columns. The opposite linear combination of the real polynomial differences translates these random columns so that the *entire* weighted polynomial agrees. Their disclosed values stay fixed because each real difference vanishes at the disclosed points. The second trace opening multiplies all its weights by the same factor. For the quotient matrices, the relative weights within each chunk are identical after removing a common power. The same translation therefore applies across chunks to both the raw random columns and their masks, preserving the linear final-mask constraint. The separate randomization matrix can be coupled identically.
5. With these couplings the DEEP-reduced codeword is the same everywhere. FRI sees the same input, folding challenges and queried positions. This accounts for the sibling evaluations and final polynomial that FRI discloses in addition to the original rows. Each mask translation is invertible conditional on the previously chosen values. [Opening equations](../adapters/leanvm/masked-client/examples/prime-fri-leaf/algebra.rs)

A regression uses the production hiding PCS on all three commitment batches.
It starts from a random 17-column trace on a 256-point subgroup and constructs
a second trace whose witness columns vanish on that subgroup. Each column
retains its masked degree bound and agrees at the queried points and the
two out-of-domain openings. All eight real quotient coordinates differ, and
all eight appended random columns participate. For the four 256-row quotient
chunks, the test computes the shifts of three free masks and derives the
fourth from the PCS constraint. It compares the weighted quotient codewords
at all 16,384 positions. The 52 base queries include a point on every
exceptional chunk domain. The check also covers all eight conjugates of the
out-of-domain point. [Trace transport](../adapters/leanvm/masked-client/examples/prime-fri-leaf/privacy/trace.rs) · [Quotient transport and FRI](../adapters/leanvm/masked-client/examples/prime-fri-leaf/privacy/quotient.rs)

The test independently salts and commits both sets of matrices, then opens
and verifies both with the same verifier coins. The separate randomization
matrix has the same field entries in both experiments. Their claimed openings,
queried field rows including opened random columns, FRI sibling field values
and final polynomial agree. The salted Merkle labels enter the separate
random-oracle argument below.

## From this calculation to a statistical bound

For one uniform z, the sufficient condition z outside F excludes probability |F|⁻⁷, approximately 2⁻²¹⁶. A zero uniform batching challenge has probability |F|⁻⁸, approximately 2⁻²⁴⁷. A fresh nine-element salt has approximately 278 bits of entropy. These are individual terms in a privacy calculation.

The three initial commitments each hash 2²⁰ rows. The eight FRI trees have depths 18, 16, 14, 12, 10, 8, 6 and 5. The fixed record profile therefore has 3,495,264 leaf hash inputs and 6,990,517 total Merkle hash inputs per client. Quotient matrices have equal height and share a single row hash. Over 64 clients these counts are 223,696,896 and 447,393,088. They count calls to domain-separated Keccak-256 on an entire input, including long rows. [FRI transcript shape](../adapters/leanvm/masked-client/examples/prime-fri-leaf/fs.rs) · [Salted matrix commitment](../adapters/leanvm/masked-client/examples/prime-fri-leaf/entropy/mmcs.rs)

Each of the 11 extension challenges accepts eight 31-bit proposals smaller than p = 2,013,265,921. A fresh digest provides eight proposals. In the independent-reply experiment the probability that any challenge in 64 proofs needs more than eight digests is bounded by

```text
64 × 11 × Σ(k = 0..7) binom(64,k) × (p/2³¹)ᵏ × (1 − p/2³¹)⁶⁴⁻ᵏ < 2⁻¹⁸⁹
```

On the complement, the 11 challenges plus 52 index draws consume at most 95 digest replies per proof. Challenges start fresh after each observation. Index draws consume four bytes each without rejection. [Guest rejection sampler](../adapters/leanvm/masked-client/examples/prime-fri-leaf/fs_challenger.py) · [Pinned Plonky3 serializing challenger](https://github.com/Plonky3/Plonky3/blob/fe5e46d755b8a7d9069778361e21b33e5978b377/challenger/src/serializing_challenger.rs)

For scale, suppose an observer makes at most q = 2⁶⁴ classical random-oracle queries across all 64 submissions. Write L for the total number of salted row inputs and T for the total number of Merkle calls plus 64 × 95 challenger calls. If each hidden salt suffix remains independently uniform until guessed, a union bound of 2L(q + L)/p⁹ is below 2⁻¹⁸⁵. If every fresh digest that must avoid a pre-existing input or collision is independently uniform at the time of that comparison, 2T(q + T)/2²⁵⁶ is below 2⁻¹⁶². The factors of two allow a comparison in each of the coupled experiments. These estimates identify the needed conditional-independence statements. They are not a theorem for Keccak or a joint bound on the full protocol. [Salted BCS transformation](https://eprint.iacr.org/2016/116) · [Explicitly programmable oracle and salted Merkle example, §4.1](https://eprint.iacr.org/2025/1015)

### Coupling the salted trees and the challenger

Consider a classical observer that queries one random oracle between complete submissions. Assume the paired algebraic executions agree on all directly disclosed field values and on every opened row when the verifier coins are fixed. Assign a fresh independent 256-bit label to each Merkle node and use the same labels in the two experiments. Assign the same independent salts to corresponding rows. A row-hash input then receives its leaf label, and a pair of child labels receives its parent label. This implements ordinary lazy sampling until a previously assigned input needs a different reply. The row, internal-node and challenger prefixes are distinct. At an opened row both experiments disclose the same salt and data. Its authentication path uses the same labels, including the roots of unopened subtrees. Repeated queries to the same opened position reuse its reply.

The two oracle tables can differ on the inputs for unopened rows. To count guesses, answer the observer using the common transcript and fresh replies, without disclosing whether it hit an unopened row. In that experiment the query is independent of that row's secret salt. Charge the first hit to its nine-field-element suffix. This argument also accounts for a fresh row accidentally reusing a previous salted input. For internal nodes, a prior oracle input must contain the correct child label at a fixed offset, or two labels must have collided. Shared branches within an authentication path already have assigned replies and incur no fresh-label charge.

The record's first challenger input contains the new trace root at a fixed offset. Every subsequent flush, including a rejection refill, starts with the preceding 32-byte digest after the challenger tag. Two later challenger inputs therefore need equal chaining prefixes to repeat. The first input of an adaptive submission still contains a fresh trace root after conditioning on the earlier observer history. Preallocate the bounded reply tape before testing for hash-input collisions. This avoids assuming that a digest conditioned on causing a refill is uniformly distributed. With the 64-session, 2⁶⁴-query budget above, the sum of the two illustrative hash terms, the refill bound and the exceptional field events is below 2⁻¹⁶². This is a conditional calculation for the ideal oracle and private uniform coins. [Challenger framing](../adapters/leanvm/masked-client/examples/prime-fri-leaf/fs.rs) · [Upstream hash challenger](https://github.com/Plonky3/Plonky3/blob/fe5e46d755b8a7d9069778361e21b33e5978b377/challenger/src/hash_challenger.rs)

The complete privacy claim still requires the fixed-coin coupling to cover the joint distribution of the actual PCS messages, including the constrained final quotient mask and every serialized opening, in this shared-oracle experiment. The executable simulator and the same-public-statement AIR regression exercise different parts of that claim. The recursive knowledge-soundness bound is a separate open requirement. [Two private authentication paths under one public record](../adapters/leanvm/masked-client/examples/prime-fri-leaf/record.rs) · [Related Plonky3 chunk formalization](https://github.com/sigilante/lean-ski/blob/5f32412097d16390b6c52859b18927ef4a6ce699/Ski/ZK/MaskChunk.lean) · [Fiat–Shamir security of FRI](https://eprint.iacr.org/2023/1071)
