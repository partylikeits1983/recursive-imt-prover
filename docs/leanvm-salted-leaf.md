# Statistical privacy of the salted leanVM client

The root command `cargo prove-leanvm-zk -n 16 -j 4` uses the v3 hiding leaf. The client proves the 35-hash IMT record relation. Each first parent authenticates and verifies both serialized leaves. The native root verifier uses the ordered records and pinned program. This page gives a working simulation argument for the **client proof received by the aggregator**, in a classical programmable random-compression model. A quantitative theorem for the entire construction and an independent cryptographic review remain open.

## Design and implementation

1. Checkpoint the full worktree, including the earlier eight-lane implementation. The earlier unsalted verifier is preserved in the pre-cleanup history at `58134dc`.
2. Keep the eight random lanes, shifted polynomial padding, one-time pads and outer Spartan checks. Append eight independently sampled 64-bit words to each level-zero Merkle leaf image, for **both** the trace and key commitments. Only the queried rows disclose their salts. Native and recursive verification hash the whole image before discarding the salt for the field arithmetic. The aligned final 64-byte compression block keeps the existing recursive BLAKE2s gadget. The leaf and tree envelope versions are 3 and 21. Both session identifiers changed.
3. Implement a public-input simulator in a separate experimental build. Exercise the ordinary wire decoder, Fiat–Shamir transcript, row authentication, outer proof and deferred program checks. Measure honest proofs with the standard binaries. The demo build applies only the eight-lane and salted-row patches.

The design follows the VEIL split between the hidden arithmetic and a proof of its verification. The published Fiat–Shamir results distinguish canonical random-oracle and duplex constructions. Here the simulator computes the actual duplex online. It programs a single Merkle compression input per client. This avoids assuming that ordinary indifferentiability of the duplex supplies a zero-knowledge simulator. [VEIL](https://eprint.iacr.org/2026/683) · [Fiat–Shamir security of FRI](https://eprint.iacr.org/2023/1071) · [Duplex Fiat–Shamir](https://eprint.iacr.org/2025/536)

## How to simulate the wire bytes

Give the simulator the ELF, fixed public shape, rates and ordered public record. It computes the public output digest. It executes the pinned guest on fixed zero advice for a dummy trace. The Fiat–Shamir instance and both verifier replays use the requested public digest. Only the prover's internal reductions use the dummy execution's output.

* It makes an honest salted commitment to the dummy trace, draws fresh pad keys, and announces an independent uniform 32-byte placeholder for the key root. It generates the encrypted core and the trace opening from the dummy execution. It obtains the public bytecode and circuit evaluations by replaying the recorder on the requested output. The simulator checks that all main opening coordinates that determine the folded weight are public in that recorder.
* It encrypts the recorded auxiliary values. For the Spartan transcript it uses zero ordinary rows of the correct size and fresh satisfying dummy rows. It computes the final key-opening weight and claimed value using the **actual recorded verifier equations** for the requested output.
* At this point it chooses a surrogate key lane satisfying that single linear claim. For a nonzero slot weight it sets the corresponding extension-valued slot to the target divided by the weight and fills the rest with zeros. An all-zero weight requires target zero. It fills the random lanes and padding, salts the rows, and constructs the tree. At the final node it assigns the previously announced root to the fresh compression input consisting of the two child digests, from the standard parameter IV with byte counter 64 and the final flag set. It then runs the ordinary weighted WHIR opening. All paths, proof-of-work nonces, length prefixes, repeated queries and serialized hints come from the usual code.
* One shared oracle table serves the sequence of clients. Programming a previously queried input aborts. The simulator's table is private experiment state. A separate process imports it to replay the native verifier on the serialized bytes. The experiment uses ordinary BLAKE2s at unprogrammed inputs to exercise the implementation. The argument models those outputs as lazy-sampled random values. The honest demo always uses concrete BLAKE2s.

## Why a simulator with different private data can work

Write `K = GF(2^64)` and `E = GF(2^192)`. Consider the following coupling, where two runs use the same visible challenges and messages.

**Trace opening.** Let λ be the vector of lane-fold weights. On the full-rank event the eight random lanes span E over K. For any change to the private data lanes one can translate the random lanes, coefficient by coefficient, to keep their combined folded polynomial fixed. This is a translation of a uniform vector. The only pre-fold trace messages involving those changed values travel under unused uniform keys. The same ciphertext can be obtained by translating its key. Each new key masks exactly one scalar. The clear running claim immediately after the fold is the inner product of the folded data and the folded public weight. Later OOD values, codewords and reductions can use the same folded data.

**Key opening.** For the public slot weight w and target, the difference δ between the real and surrogate key rows satisfies ⟨w,δ⟩ = 0 after expanding extension slots into base words. Choose base-field coefficients cᵢ for the random lanes with Σ λᵢ cᵢ = λ₀. Translate random lane i by cᵢδ. This keeps the folded row and each lane's dot product against w fixed. The pre-fold sumcheck for a weight supported on lane zero uses linear combinations of precisely those dot products. This preserves its clear messages too.

**Opened columns in either commitment.** After either translation the lane differences D satisfy Σ λᵢ Dᵢ = 0. For each distinct queried evaluation point x choose a padding correction with value Dᵢ(x)/W(x) in lane i. The shifted padding factor W never vanishes on the evaluation domain. Use the same K-linear interpolation operator in every lane to obtain the padding coefficient corrections. It exists because the number of distinct queries is at most the number of independent padding coefficients. Linearity makes the λ-weighted sum of the corrections zero in every coefficient. Thus all opened rows, their folded padding and the entire folded data can agree simultaneously. Repeated queries reuse the same row and salt.

**Outer proof.** For fixed preceding challenges the additive mask's constant makes the initial sum uniform. Each round sends the linear and quadratic coefficients. Their fresh mask coefficients have nonzero multiplier α, so together with the constant this gives a triangular invertible change of variables for fixed row sides. It leaves the independent dummy operands free conditional on those messages. Let u,v be the equality weights of the two dummy rows at the final point. For nonzero unequal u,v, conditioning on the first two terminal evaluations leaves two free uniform operands. The last evaluation is a translated and scaled product of two translated uniform elements. Its distance to uniform is at most 1/|E|. Replacing the ordinary row sides therefore costs at most 2/|E| by comparison via uniform. Zero α, a zero weight and u=v are separate bad events. The two row indices are distinct, so the difference of their multilinear equality weights is a nonzero polynomial of degree at most the number of rounds.

**Authentication and adaptive queries.** In the ideal-compression argument, first assign random labels to the level-zero Merkle tree nodes. Answer the public transcript and reveal the salted rows and paths at the queried positions. The interpolation coupling above applies after those indices have been drawn. Later commitments can be computed honestly from the common folded data. For an unopened level-zero row the last compression input has an independent secret 512-bit salt, even given its data and all other salts. An unseen internal label has 256 bits. The argument charges a premature input guess, label collision, or repeated state once across the shared oracle. Opened paths must be mutually consistent, including across repeated and adjacent queries. The algebraic coupling protects the disclosed rows after their salts become public.

## Security budget and scope

The game gives a classical adversary a bounded oracle and treats fresh OS draws as independent coins. At most 64 clients use the same oracle. For the algebraic coupling at the measured rate, the rank failure term across 128 commitments is below 2⁻¹⁸² under fresh uniform fold coordinates. For a Spartan with ℓ ≤ 24 the two zero-weight events and the equal-weight event together cost at most 3ℓ/|E| by polynomial degree. Add the zero multiplier, the terminal product term and any exceptional challenges required for the recorder and its divisions. The relevant privacy target is a **sum** below 2⁻¹²⁸ for the batch. [Fold rank calculation and opening parameters](leanvm-native-zk-results.md#privacy-of-the-eight-lane-experiment)

A concrete accounting must include honest and simulator queries as well as the adversary's budget of 2⁴⁰. For illustration, with T ≤ 2⁵⁰ total compression calls and fresh 256-bit labels, a birthday term T²/2²⁵⁶ is at most 2⁻¹⁵⁶. This is conditional arithmetic. A complete reduction still needs to bound T and the grinding tail, count the guesses and collisions across both games, handle adaptive conditioning, and justify fixed accepted shape for the compiled guest. The padding translation and public-input simulator make statistical privacy of individual native leaves plausible in this model. Indistinguishability depends on the coupling and oracle analysis.

Honest recursive proofs verify under the concrete hash. Extending the native simulation to an indistinguishability theorem for the entire recursive computation also needs correspondence between the shared oracle and the parent's arithmetic implementation of BLAKE2s. The simulator replay exercises native leaves. The hash-query accounting, 128-bit recursive knowledge-soundness ledger and Solidity settlement remain separate open obligations.

## Measured cost

These warm runs used four M2 Pro threads, `-j 4`, the same pinned IMT program, rates and statement. Each run used fresh client records and masks. The aggregation clock includes serialized proof receipt, parent proving, persistence and verification in another process. Times below exclude reusable setup and client proving. The rows compare runs from the same shared machine at different times.

| Measurement | Eight-lane checkpoint | Salted v3 |
| --- | ---: | ---: |
| Pair receipt to verified parent | 0.786 s, one run | 0.821 s median, 0.814–0.850 s |
| 16 clients, receipt to verified root | 15.310 s median, 15.206–19.297 s | 15.888 s median, 15.366–15.909 s |
| Median of the three per-run median client proving times at 16 clients | 1.691 s | 1.792 s |
| Serialized client bytes at 16 clients | 521,854–524,990 | 550,494–553,502 |
| Final proof bytes at 16 clients | 298,567–299,143 | 298,183–299,175 |
| Independent native root check at 16 clients | 39–44 ms | 41–49 ms |
| Reusable circuit setup per process | 0.197–0.234 s | 0.197–0.220 s |
| Highest observed parent prover RSS at 16 clients | 4.89 GiB | 4.49 GiB |
| First-parent circuit rows | 598,830 | 599,735 |

The 16-client median ratio is 1.04× and the client ratio is 1.06×. Each first parent authenticates 904 additional BLAKE2s blocks. Its committed geometry stays at 14,454,784 words. The native audit also rejected altered, omitted and reordered records, opening corruption, wrong-mode and wrong-program inputs. The model accepted two serialized views in a fresh process with their shared oracle table. Both the unprogrammed native control and the standard first-parent prover rejected the simulated key opening.

The split-crate CLI was also checked with two fresh 16-client batches on the shared M2 Pro. With the Rust test suite running concurrently, it verified in 30.417 s and crossed the 20 s threshold during the first upper merge level. Repeating the same `cargo prove-leanvm-zk -n 16 -j 4` profile after the Rust tests finished took 18.812 s. The three upper levels took 5.878, 4.269 and 5.359 s on the first run and 4.290, 2.213 and 2.057 s on the repeat. The latter root was 298,855 bytes and its native check took 59 ms. These are individual receipt-to-verification runs on different machine loads.

### Apple M4 Pro at the current pin

These runs used the current pin, four M4 Pro threads and `-j 4`, on AC power with the CPU at least 92% idle before each run. Each run used fresh client records and masks, and the clock is the same as above.

| Measurement | Apple M4 Pro, current pin |
| --- | ---: |
| Pair receipt to verified parent | 0.392 s median, 0.391–0.398 s |
| 16 clients, receipt to verified root | 6.247 s median, 6.231–6.264 s |
| Median of the three per-run median client proving times at 16 clients | 0.898 s |
| Serialized client bytes at 16 clients | 550,494–554,110 |
| Final proof bytes at 16 clients | 298,183–299,015 |
| Independent native root check at 16 clients | 4 ms |
| Reusable circuit setup per process | 0.101–0.105 s |
| Highest observed parent prover RSS at 16 clients | 6.45 GiB |

## Reproduce the simulation

In a disposable checkout of upstream leanVM at the revision in `crates/prove-leanvm-zk/upstream-revision`, run the commands below. Set `adapter` to the absolute path of this repository's `crates/prove-leanvm-zk` and `records` to a saved public `records.bin` file. Use a new output path for `views`. The ordinary demo build and its proof tree can be exercised from this repository with `cargo prove-leanvm-zk -n 16 -j 4`.

```sh
"$adapter/prepare.sh" "$PWD" --salted-rows
git apply "$adapter/simulator.patch"
cp "$adapter/simulator.rs" crates/leanvm_core/examples/imt_model.rs
cargo +1.98.1 build --locked --release -p leanvm --example imt_model
model=target/release/examples/imt_model
guest=programs/imt-record/guest/target/riscv64im-unknown-none-elf/release/imt-record
"$model" generate "$guest" "$records" "$views"
"$model" verify "$guest" "$records" "$views"
```
