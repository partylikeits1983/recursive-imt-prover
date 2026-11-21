# Fast private IMT client proofs in leanVM

The first milestone is **two fresh, statistically hiding client proofs into one independently verified leanVM parent**. Start the aggregation clock when the two serialized proofs arrive. This measures the step a privacy pool actually has to pay for each pair of users.

### Tune above 20 seconds and stop at 60 seconds

Use one wall clock for each aggregation attempt on four M2 Pro threads. Start with all serialized client proofs available and finish when the aggregate verifies independently in native code. Include every proof-dependent preparation step, wrap and merge. Apply the same thresholds to the first pair and to the **entire** 16-client batch. Record client proof generation and reusable setup separately. The first-pair target is 1 second.

| Elapsed aggregation time | Agent action |
| --- | --- |
| Over 20 s | Flag the run as slow and capture the active stage. Let it finish within the 60 s cap. Even if it verifies, use the stage timings to tweak the design, then retry the same batch size before scaling up. |
| 60 s with no verified result | Stop the attempt and its workers immediately. Record the last completed stage and elapsed time. Make a concrete design or implementation change, then retry the same batch size with a fresh 60 s clock. |

Record the bottleneck, the change and the before/after timings. For example, if the first parent spends most of its time combining opened columns, try a narrower trace and count how many values the guest must combine. If that still dominates, try the native masked leaf candidate. Every retry must verify the full record with the same privacy and soundness requirements.

## What we already know

The existing BabyBear client proves the full privacy-pool record. On a shared M2 Pro, 16 clients took a median of 15.29 s each and produced 416,454–422,950 bytes each. Native Rust verification took 150 ms for all 16. Yet two concurrent two-thread workers each took about an hour to prove one verification inside leanVM. The adapter splits each verification into 438 proofs, including 254 for combining opened values and 131 for circuit identities, then joins them with 437 more proofs. Merging two already wrapped clients took 2.035 s. The expensive boundary is the first time leanVM consumes a client's proof. The existing client and custom circuit remain available as baselines. [Measurements and task breakdown](binary-security.md) · [Current client privacy analysis and open proof obligation](babybear-client-privacy.md)

## 1. Fix the statement and security budget

### What one client proves

Each client proves knowledge of the **preimage of an input record commitment** and **a private Merkle path from that commitment to the public IMT root**. The same proof binds a public input tag to the record's secret nonce and proves that the public output commitment carries exactly the input quantity. All three candidate designs must prove this complete statement on the client device.

| What the aggregator receives | What the client keeps private |
| --- | --- |
| One serialized statistically ZK proof and the ordered record `(root, input_tag, output_commitment)`. Each public field is 32 bytes. | Input label, input nonce, output label and output nonce (32 bytes each), one unsigned 64-bit quantity, a 32-bit leaf index, and 32 sibling hashes (32 bytes each). The computed input leaf and intermediate path hashes also stay private. |

The verifier accepts a proof of knowledge of a single witness satisfying **all** of these constraints. Here `H` is Ethereum Keccak-256, `||` concatenates bytes, the quoted prefixes are ASCII bytes, and `q` is the same eight-byte little-endian quantity throughout.

1. Compute the input leaf as `H("IMT-RECORD-OPEN1" || input_label || input_nonce || q)`.
2. Starting at that leaf, traverse the 32 private siblings from bottom to top. At level `i`, read bit `i` of the private index, least significant bit first. For a zero bit use `(current, sibling)` as the left and right children. For a one bit use `(sibling, current)`. Compute `current = H("IMT-KECCAK-NODE1" || left || right)` and require the final value to equal the public `root`.
3. Require `H("IMT-RECORD-USED1" || input_nonce) == input_tag`, using the nonce from step 1. Its deterministic tag lets the pool detect a repeated spend. The pool checks tag uniqueness and root eligibility at settlement.
4. Require `H("IMT-RECORD-OPEN1" || output_label || output_nonce || q) == output_commitment`, using the quantity from step 1.

Use the same vectors in every backend. Check that changing a path direction or sibling, substituting a nonce for the tag calculation, or using a different output quantity fails against the original public record. [Hash encoding](../src/binary/tree.rs) · [Circuit constraints](../src/binary/relation.rs) · [BabyBear record tests](../adapters/leanvm/masked-client/examples/prime-fri-leaf/record.rs)

### Who learns what

The aggregator must be able to verify every client proof using just its public record and the pinned verifier parameters. Statistical ZK requires a simulator given only the public statement to reproduce the aggregator's proof view within the stated statistical distance, in the declared hash model. This covers the client proof as received, before any wrapping takes place. Parents can be non-hiding because their inputs consist of these already-protected proofs and public records. The final root binds the ordered public records and their count.

Select parameters from published, proven bounds for **128-bit classical knowledge soundness**, relying only on hash security. Account for the leaf, Fiat–Shamir transform, recursive parents, terminal proof and batch composition at the supported maximum of 64 clients. Record the hash model, adversary query budget and each error term. Establish statistical ZK for the aggregator's complete view, including commitments, opened rows, authentication paths and transcript messages, with fresh private randomness per client. For example, a batch privacy target of 2⁻¹²⁸ over 64 adaptive clients allows at most 2⁻¹³⁴ per client under a simple hybrid bound. A production profile requires a reviewed argument covering the exact serialized protocol. [Existing security analysis](binary-security.md)

## 2. Prototype the cheapest complete opening verifier

Use BabyBear as the reference. Give native leanVM masking an early feasibility test because it could remove the separate client-proof wrapping step. For each candidate, execute its complete hiding opening verifier in the guest and count steps before running a parent prover. Compare all three on the same record and security budget.

| Candidate | First experiment in leanVM |
| --- | --- |
| Narrow BabyBear STARK | Rework the Keccak trace to open fewer columns per row. Keep the hiding PCS, regenerate its parameters for the new trace, and measure the full cost of combining and authenticating the openings. Check whether extra trace rows or queries erase the gain. |
| Native leanVM leaf with optional masking | Run the IMT guest on the client. Produce its execution proof in hiding mode, then have an ordinary non-hiding parent verify two such proofs directly. Measure the extra cost on both the client and the first parent. |
| Binary-field client based on leanPCS | Adapt the specialized depth-32 Keccak membership circuit to all 35 record hashes. Its reduction yields three polynomial opening claims. Implement and time all three with a hiding opening protocol. Include the cost of its cubic extension over the binary base field. |

The leanPCS membership privacy proof assumes a ZK polynomial commitment scheme. Its ordinary WHIR openings expose additional data. For the leanPCS candidate, first map a published hiding construction to the exact field, evaluation domain and transcript, then recalculate the masking and soundness bounds for our circuit. An opening with an unresolved privacy argument can supply a timing baseline only. [leanPCS membership protocol](https://github.com/leanEthereum/leanPCS/blob/2510e3bfaed7ffcd176f7f428aaf74b57f9de920/docs/membership/PROTOCOL.md) · [Zero-Knowledge IOPPs for Constrained Interleaved Codes](https://eprint.iacr.org/2026/391)

### How to test masking inside leanVM

1. **Make hiding a versioned leaf proof profile.** Give the experiment two selectable modes, plain and hiding. Bind the profile to the Fiat–Shamir transcript and pin the hiding profile and IMT program in the first parent. Test that a plain leaf, a relabeled proof and a proof for a different program all fail that verifier. Higher parents use the ordinary recursion profile.
2. **Start with the Keccak-only proof.** Use upstream's standalone Keccak-batch verifier to test a masked commitment, out-of-domain evaluation, Keccak reduction and full WHIR opening together. Write down how to simulate every witness-dependent message using public inputs, and how many independent mask values those disclosures consume. Merkle salts alone leave opened row values and sumcheck messages visible. [Keccak-batch verifier and execution verifier](https://github.com/leanEthereum/leanVM/blob/73c2cc094c0be4a1c5af6ec613e8021c9e16da87/crates/verifier/src/lib.rs)
3. **Extend to the full IMT execution.** Cover CPU and memory tables, bus checks, Keccak and their joint opening in the same simulation and soundness analysis. Check that announced table sizes and proof length depend only on the public execution shape, padding if needed. Implement the matching native and recursive verification paths, including the deferred bytecode check. Advance only when the full transcript fits the security budget in section 1. [Recursive guest](https://github.com/leanEthereum/leanVM/blob/73c2cc094c0be4a1c5af6ec613e8021c9e16da87/guests/lean_ethereum.py)
4. **Measure the cost of the toggle.** Run the same full-record guest and inputs in both modes on the same build, hardware, thread count and soundness profile. Compare leaf proving time and bytes, first-parent guest steps and wall time, and the next ordinary merge. Use fresh client randomness for every hiding proof. Report the Keccak-only result separately from the full two-client milestone below.

## 3. Prove two leaves before scaling

For the viable candidate with the lowest measured verification cost, write one leanVM guest that reads two complete client proofs and their public records. Pin the verifier parameters and circuit identity. The guest must reproduce Fiat–Shamir challenges, check the circuit identities and every opening, authenticate the commitments, and emit the ordered parent digest and count. Verify the saved parent in a fresh process using the pinned program and the two expected public records.

Proposed engineering targets on four M2 Pro threads are **2 s per client** and **1 s from receipt of both proofs to a verified parent**. Record the median and range of three fresh runs, proof bytes, guest steps and peak memory. Charge every proof-dependent preparation or conversion to the stage that performs it. Report reusable cold setup separately. If the pair misses the target, profile guest field arithmetic, hashing and opening checks before spending time on a larger tree.

## 4. Aggregate 16 and settle the root

Expose the candidate through `cargo prove -n 16 -j 4`. Generate 16 independent clients, produce eight first-level parents, then make seven ordinary non-hiding leanVM merges. Report client time, first-level aggregation, upper merges, total wall time, final proof bytes and native verification time separately. Recompute the digest and count from the externally supplied ordered records so settlement binds every root, tag and output commitment. Exercise shared roots and odd batch sizes, and check rejection of changed fields, reordered or omitted records, corrupted openings and the wrong program key. [Ordered tree statement](../src/binary/aggregation_tree.rs) · [Solidity record binding](../crates/evm-verifier/contracts/ImtBatchStatement.sol)

Finally, verify that same saved terminal proof and public record list in Solidity on an unmodified Ethereum EVM. The acceptance criterion is a successful transaction using **at most 11,000,000 gas including calldata**, with the deployed verifier bytecode and transaction receipt recorded. Keep EVM encoding and deployment in the verifier crate so the Rust prover remains independent of the settlement chain. [Existing EVM verifier measurements](ethereum-root-verification.md)
