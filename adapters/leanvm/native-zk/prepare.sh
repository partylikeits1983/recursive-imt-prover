#!/bin/sh
set -eu

# Build in a disposable checkout of upstream leanVM.
root="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    printf '%s\n' "usage: $0 CHECKOUT [--eight-lanes]" >&2
    exit 2
fi
checkout="$(CDPATH='' cd -- "$1" && pwd)"
pin="$(cat "$root/upstream-revision")"
test "$(git -C "$checkout" rev-parse HEAD)" = "$pin"
case ${2-} in
    --eight-lanes)
        patch="$root/eight-lanes.patch"
        if ! git -C "$checkout" apply --reverse --check "$patch" 2>/dev/null; then
            git -C "$checkout" apply "$patch"
        fi
        ;;
    "")
        if git -C "$checkout" apply --reverse --check "$root/eight-lanes.patch" 2>/dev/null; then
            printf '%s\n' "use an unpatched checkout for the upstream profile" >&2
            exit 2
        fi
        ;;
    *) exit 2 ;;
esac

guest="$checkout/programs/imt-record/guest"
mkdir -p "$guest/src" "$guest/.cargo"
cp "$root/guest.rs" "$guest/src/main.rs"
cp "$checkout/programs/shielded/guest/.cargo/config.toml" "$guest/.cargo/config.toml"
cat > "$guest/Cargo.toml" <<'TOML'
[package]
name = "imt-record"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
leanvm_guest = { path = "../../../sdk" }

[workspace]
TOML

(
    cd "$guest"
    CARGO_TARGET_DIR="$guest/target" RUSTC_BOOTSTRAP=1 cargo +1.98.1 build --release
)

examples="$checkout/crates/leanvm_core/examples"
mkdir -p "$examples"
cp "$root/host.rs" "$examples/imt_record.rs"
cp "$root/../../../src/binary/tree.rs" "$examples/imt_reference_tree.rs.inc"
if ! rg -q '^anyhow = ' "$checkout/crates/leanvm_core/Cargo.toml"; then
    python3 - "$checkout/crates/leanvm_core/Cargo.toml" <<'PY'
import sys
from pathlib import Path

manifest = Path(sys.argv[1])
manifest.write_text(manifest.read_text().replace(
    "[dev-dependencies]\n", '[dev-dependencies]\nanyhow = "=1.0.104"\nsha3 = "=0.10.9"\n'
))
PY
fi
(
    cd "$checkout"
    CARGO_TARGET_DIR="$checkout/target" cargo +1.98.1 build --release -p leanvm --example imt_record
)
