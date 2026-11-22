# Development map

| Path | Responsibility |
| --- | --- |
| [prove-circuit](../crates/prove-circuit/) | Custom masked record circuit, first aggregator, cyclic merge, native verification and circuit tests |
| [flock-backend](../crates/flock-backend/) | Custom prover's binary-field arithmetic, product-bus and linked Keccak machinery |
| [prove-leanvm-zk](../crates/prove-leanvm-zk/) | Pinned leanVM build, record guest, masking patches, host, proof tree orchestration and public-input simulator |
| [imt-common](../crates/imt-common/src/) | Shared IMT hash encoding, reference tree and terminal tree display |
| [evm-verifier](../crates/evm-verifier/) | Solidity verification, calldata encoding and fixture replay |
| [benchmarks](../benchmarks/) | Historical circuit measurements |

Run the CLI from the repository root. The Solidity suites use Foundry 1.5.1 and solc 0.8.28, as pinned in CI and foundry.toml. The README gives the supported commands, accepted batch sizes and verification inputs. [Proving and verification](../README.md)

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --lib --bins
forge test --root crates/evm-verifier
```

The circuit tests include an opt-in four-client full-tree test that independently accepts the saved statement and rejects an altered digest. The leanVM host has protocol and shape checks for the pinned guest. [Circuit integration tests](../crates/prove-circuit/tests/cyclic_tree.rs) · [leanVM host](../crates/prove-leanvm-zk/host.rs)
