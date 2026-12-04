# Recursive IMT prover

Both provers check the same private depth-32 Ethereum Keccak IMT record and aggregate an ordered batch into one proof. The custom circuit encodes the record checks directly over binary fields. The masked leanVM prover runs them as a RISC-V program and verifies its execution proofs recursively. Run either command from the repository root.

```sh
cargo prove-circuit -n 16 -j 4
cargo prove-leanvm-zk -n 16 -j 4
```

| | Custom circuit | Masked leanVM |
| --- | --- | --- |
| Client | A purpose-built circuit proves the record constraints over binary fields | A RISC-V guest executes the record checks and produces a salted, masked execution proof |
| First aggregation | A circuit verifies two masked child proofs | The leanVM first-parent circuit directly verifies two execution proofs |
| Higher levels | One reusable cyclic merge circuit and verifier key | The ordinary leanVM recursive verifier checks parent proofs |
| Batch sizes | 4, 8, 16, 32, 64 | Any count from 1 through 64 |
| Saved root | `aggregate.proof` | `parent.lvm` |
| Implementation | [prove-circuit](crates/prove-circuit/) | [prove-leanvm-zk](crates/prove-leanvm-zk/) |

Each default client proves knowledge of an input record opening and its private membership path, binds the public input tag to the same nonce, and carries the same private 64-bit quantity into the output commitment. Its public record is `root || input_tag || output_commitment`, three 32-byte fields in order. Both demos generate synthetic witnesses. Each backend uses its own aggregate format and verifier. [Record constraints](docs/protocol.md) · [Shared Keccak encoding](crates/imt-common/src/tree.rs)

## Measured performance

On an Apple M4 Pro with four prover threads and `-j 4`, on AC power with an otherwise idle CPU, **16 fresh masked leanVM proofs aggregated and verified in a median of 6.247 s** over three runs. The clock starts when all serialized client proofs are available and stops when a separate native process verifies the saved root. It includes proof decoding, every parent and merge, and writing the root to disk. Client proving and reusable setup are timed separately.

| Masked leanVM batch | Median of three runs (range) |
| --- | --- |
| 2 clients → 1 verified parent | 0.392 s (0.391–0.398 s) |
| 16 clients → 1 verified root | 6.247 s (6.231–6.264 s) |

The 16-client roots were **298,183–299,015 bytes**, and each native verification took **4 ms**, included in the total. Each of the 16 client proofs took 0.830–1.032 s to generate with up to four clients proving concurrently. Reusable setup took 0.10 s in the aggregation process and in the verifier. Before the current leanVM pin, the same command took a median of 15.888 s on a shared Apple M2 Pro. [Masking profile and stage timings](docs/leanvm-salted-leaf.md#measured-cost)

For the **custom circuit**, a four-client run on that shared Apple M2 Pro with the same thread budget took **130.0 s** from completion of the last client proof to independent root verification. Its root was **948,309 bytes**, and native verification took **290 ms**. The custom scheduler can start a parent as soon as both children finish. This measurement therefore has a different batch size and start point from the leanVM timings. The custom CLI writes these measurements to `report.json` when run with `--keep --out`. [Custom tree and scheduling](docs/aggregation-tree.md)

## Run and verify the custom circuit

![Custom circuit proving a 16-client tree with active leaves and first aggregations](docs/images/tree-demo.png)

```sh
cargo prove-circuit -n 4 -j 4 --threads 4 --keep --out run/circuit-four
cargo prove-circuit --verify --out run/circuit-four
```

Use a new output directory when saving a run. The bundle includes the aggregate proof, public statement, verifier key, trusted metadata and report. To check a bundle supplied by someone else, pass your own trusted verifier metadata and expected 33-byte statement. Encode the ordered digest followed by the one-byte count as hex.

```sh
cargo prove-circuit --verify --out run/circuit-four \
  --trusted "$TRUSTED_JSON" --expected-statement "$STATEMENT_HEX"
```

The layout, child masking scheme and reusable merge key are documented separately. The custom child's statistical privacy and the full recursive knowledge-soundness bound remain open. [Circuit walkthrough](docs/prover-methodology.md) · [Aggregation and digest](docs/aggregation-tree.md) · [Security analysis](docs/binary-security.md)

## Run and verify masked leanVM

The first run builds a pinned checkout of leanVM's `riscv-exploration` branch under `run/native-zk-toolchain/` and applies the IMT masking patches. On macOS or Linux install Git, Python 3, ripgrep and the repository's Rust toolchain with its `rust-src` component. [Pinned revision](crates/prove-leanvm-zk/upstream-revision)

```sh
rustup component add rust-src
cargo prove-leanvm-zk -n 16 -j 4 --threads 4 --out run/leanvm-sixteen
cargo prove-leanvm-zk --verify --out run/leanvm-sixteen --records run/leanvm-sixteen/records.bin
```

The terminal shows a proof tree. Its two verifier colors identify the first parents and the recursive merges. The leaves are client proofs. `-j` controls simultaneous proofs and `--threads` caps the prover thread budget. The host saves fresh serialized clients, the ordered record list, one root proof and a stage log. Verification uses the pinned IMT program and finishes in a separate native process. In an application, supply an independently obtained ordered record list with `--records`. The verifier rejects duplicate real input tags. For odd widths, the tree repeats the final node for padding. [Guest](crates/prove-leanvm-zk/guest.rs) · [Prover and verifier](crates/prove-leanvm-zk/host.rs)

The default `--profile hiding` masks the trace and witness-dependent proof messages, uses eight random lanes and salts authenticated level-zero rows. The first parent pins the hiding mode. Pass `--profile plain` at both proving and verification to run the non-hiding control on the same build. A separate simulator constructs serialized leaf views from public records in a programmable compression model. Statistical privacy for the entire batch and 128-bit recursive knowledge soundness still need a reviewed bound. [Masking construction, simulator and open obligations](docs/leanvm-salted-leaf.md)

### Open the recursive verifier ISA in VS Code

```sh
code -g "$(cargo prove-leanvm-zk --print-isa):17"
```

The command resolves the local pinned checkout. The six table definitions in `rec/table.rs` are `EMUL`, `EXK`, `HASH`, `SPLIT`, `CAST` and `PUB`. In the same checkout, `rec/verifier/riscv.rs` builds the execution-proof verifier for the first parents and `rec/verifier/recursion.rs` builds the upper-level verifier. Both use that ISA. [Pinned revision](crates/prove-leanvm-zk/upstream-revision)

## Settlement

The custom circuit has a separate Solidity terminal-verifier implementation and 64-client fixtures. Its measured gas exceeds the 11 million gas target. The masked leanVM demo currently verifies its saved root natively. Solidity verification of that wire format remains open. [EVM implementation and tests](crates/evm-verifier/) · [Measurement history](docs/ethereum-root-verification.md)
