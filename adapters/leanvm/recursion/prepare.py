"""Run genuine binary LeanVM recursion on independently proved depth-32 IMT preimages."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from zipfile import ZipFile

PIN = "73c2cc094c0be4a1c5af6ec613e8021c9e16da87"
SRC = Path(__file__).resolve().parent
BABYBEAR_KERNELS = ("profile.bin", "bind.py", "fold.py", "air.py", "open.py")
# SHA-256 of the concatenated SHA-256 digests of the record profile and its
# four kernels. A proof bundle cannot substitute its own verification program.
BABYBEAR_PROFILE = "c7a09bf7f4c1eef4270b10adbbed59d96df9aca1102681277f188e795134318c"


def snapshot_babybear(source, destination):
    digest = hashlib.sha256()
    with ExitStack() as stack:
        archive = None if source.is_dir() else stack.enter_context(ZipFile(source))
        for name in BABYBEAR_KERNELS:
            with (archive.open(name) if archive else (source / name).open("rb")) as stream:
                content = stream.read(1_048_577)
            if len(content) > 1_048_576:
                raise ValueError("oversized BabyBear verifier kernel")
            digest.update(hashlib.sha256(content).digest())
            (destination / name).write_bytes(content)
    if digest.hexdigest() != BABYBEAR_PROFILE:
        raise ValueError("BabyBear verifier kernels differ from the pinned record profile")


def guest(original, masked=None, variable_count=False):
    # Retain upstream verification, bytecode-claim batching and its public statement encoding.
    start = original.index("def main():")
    end = original.index("def aggregate_claims(", start)
    standalone = (SRC.parent / "imt_preimage.py").read_text()
    path_start = standalone.index("def main():") + len("def main():")
    path_end = standalone.index("    public = ", path_start)
    leaf = "def imt_path():" + standalone[path_start:path_end] + "    return current[0], current[1]\n"
    if masked is not None:
        constants, leaf = masked.read_text().split("from snark_lib import *", 1)
        # zkDSL collects module constants before the first function.
        original = constants + "\n" + original
        start = original.index("def main():")
        end = original.index("def aggregate_claims(", start)
    # After the 15-byte domain, the digest's low byte occupies the high byte of the first cell.
    split = [
        "def imt_split(word):",
        "    bits = StackBuf(128)",
        '    hint_witness(bits, "word_bits")',
        "    for i in unroll(0, 128):",
        "        assert bits[i] * bits[i] == bits[i]",
    ]
    for name, begin, finish, shift in [("original", 0, 128, 0), ("head", 0, 8, 120), ("tail", 8, 128, -8)]:
        split.append("    " + name + " = 0")
        split.extend(f"    {name} += {1 << (i + shift)} * bits[{i}]" for i in range(begin, finish))
    split.extend(["    assert original == word", "    return head, tail", ""])
    leaf_tag = int.from_bytes(b"IMT-AGG-LEAF-V3", "little")
    pair_tag = int.from_bytes(b"IMT-AGG-NODE-V2", "little")
    recipes = f"""
def imt_hash_leaf(a, b):
    out = StackBuf(2)
    ah, at = imt_split(a)
    bh, bt = imt_split(b)
    keccak([{leaf_tag} + ah, at + bh], [bt, 0], out, tail=[0, 0, 0, 0], len=111)
    return out[0], out[1]

def imt_hash_pair(a, b, right0, right1, half):
    out = StackBuf(2)
    ah, at = imt_split(a)
    bh, bt = imt_split(b)
    keccak([{pair_tag} + ah, at + bh], [bt + {1 << 120} * half, right0], out, tail=[right1, half, 0, 0], len=81)
    return out[0], out[1]
"""
    main = (SRC / "imt_guest.py").read_text()
    if variable_count:
        split_start = main.index('        half = hint_witness("child_count")')
        split_end = main.index("        pair = StackBuf(4)", split_start)
        main = main[:split_start] + (
            "        left, right = imt_counts(n)\n"
            "        counts = StackBuf(2)\n"
            "        counts[0] = left\n"
            "        counts[1] = right\n"
        ) + main[split_end:]
        main = main.replace("pair[3], half)", "pair[3], left, right)")
        main = main.replace("i + 1], half,", "i + 1], counts[i],")
        recipes = recipes.replace("right1, half):", "right1, left_count, right_count):")
        recipes = recipes.replace("* half, right0", "* left_count, right0").replace("[right1, half,", "[right1, right_count,")
        main = (SRC / "imt_counts.py").read_text() + "\n" + main
    return "".join([
        original[:start], leaf, "\n".join(split), recipes,
        main, "\n", original[end:],
    ])


def build(dest, checkout, target=None, masked=None, variable_count=False, babybear=None, round_bits=125):
    if checkout:
        src = str(checkout.resolve())
    else:
        sibling = SRC.parents[3] / "leanVM"
        src = "https://github.com/leanEthereum/leanVM.git"
        if (sibling / ".git").exists() and subprocess.run(
            ["git", "-C", str(sibling), "cat-file", "-e", PIN + "^{commit}"],
            stderr=subprocess.DEVNULL,
        ).returncode == 0:
            src = str(sibling)
    if dest.exists():
        raise FileExistsError("the build directory must be fresh")
    subprocess.run(["git", "init", "-q", str(dest)], check=True)
    subprocess.run(["git", "fetch", "-q", "--depth=1", src, PIN], cwd=dest, check=True)
    subprocess.run(["git", "checkout", "-q", "--detach", "FETCH_HEAD"], cwd=dest, check=True)
    subprocess.run(["git", "apply", str(SRC / "terminal-transcript.patch")], cwd=dest, check=True)
    subprocess.run(["git", "apply", str(SRC / "terminal-compact.patch")], cwd=dest, check=True)
    if round_bits == 128:
        subprocess.run(["git", "apply", str(SRC / "round128.patch")], cwd=dest, check=True)
        checker = dest / "crates/experimental_prover/pcs/src/bin/imt-check-round128.rs"
        checker.parent.mkdir(exist_ok=True)
        shutil.copyfile(SRC / "check_round128.rs", checker)
    # The isolated directory otherwise picks up the user's global Rust toolchain.
    shutil.copyfile(SRC.parents[2] / "rust-toolchain.toml", dest / "rust-toolchain.toml")
    code = dest / "guests/lean_ethereum.py"
    body = guest(code.read_text(), masked, variable_count)
    if babybear is not None:
        from babybear_source import attach
        body, bb_shape = attach(body, babybear)
    code.write_text(body)
    package = dest / "crates/aggregation"
    prover = (SRC / "prover.rs").read_text().replace("const MASKED_CLIENT: bool = false;", f"const MASKED_CLIENT: bool = {str(masked is not None).lower()};")
    prover = prover.replace("const VARIABLE_COUNT: bool = false;", f"const VARIABLE_COUNT: bool = {str(variable_count).lower()};")
    if babybear is not None:
        driver = (SRC / "babybear_driver.rs").read_text().replace("BB_SHAPE_PLACEHOLDER", repr(list(bb_shape)))
        prover = prover.replace("const BABYBEAR_CLIENT: bool = false;", "const BABYBEAR_CLIENT: bool = true;")
        prover = prover.replace("// BABYBEAR_COMMANDS", "if let Some(result) = bb_command(args) { return result; }")
        prover += "\n" + driver
    (package / "src/imt.rs").write_text(prover)
    with open(package / "src/lib.rs", "a") as f:
        f.write("\npub mod imt;\n")
    with open(package / "Cargo.toml", "a") as f:
        f.write('\n[dependencies.experimental_lean_vm_core]\npath = "../experimental_prover/lean_vm_core"\n')
    binary = package / "src/bin"
    binary.mkdir(exist_ok=True)
    (binary / "imt-recursion.rs").write_text(
        'fn main() -> Result<(), String> { aggregation::imt::run(&std::env::args().skip(1).collect::<Vec<_>>()) }\n')
    # The experimental prover is already a locked workspace package.
    lock = dest / "Cargo.lock"
    body = lock.read_text()
    deps = body.index(' "fiat_shamir_prover",', body.index('name = "aggregation"'))
    lock.write_text(body[:deps] + ' "experimental_lean_vm_core",\n' + body[deps:])
    build_args = ["cargo", "build", "--locked", "--release", "-p", "aggregation", "--bin", "imt-recursion"]
    if round_bits == 128:
        build_args.extend(["-p", "experimental_pcs", "--bin", "imt-check-round128"])
    target_dir = (dest / "target") if target is None else target
    subprocess.run(build_args, cwd=dest, check=True, env={**os.environ, "CARGO_TARGET_DIR": str(target_dir)})
    if round_bits == 128:
        subprocess.run([target_dir / "release/imt-check-round128"], check=True, stdout=sys.stderr)


def cached(directory, checkout, masked=None, variable_count=False, babybear=None, round_bits=125):
    import fcntl

    inputs = [Path(__file__), SRC / "prover.rs", SRC / "imt_guest.py", SRC.parent / "imt_preimage.py",
              SRC / "terminal-transcript.patch", SRC / "terminal-compact.patch", SRC.parents[2] / "rust-toolchain.toml"]
    if masked is not None:
        inputs.append(masked)
    if round_bits == 128:
        inputs.extend([SRC / "round128.patch", SRC / "check_round128.rs"])
    if babybear is not None:
        inputs.extend([SRC / "babybear_guest.py", SRC / "babybear_source.py", SRC / "babybear_driver.rs", babybear / "profile.bin"])
        inputs.extend(babybear / (kind + ".py") for kind in ("bind", "fold", "air", "open"))
    if variable_count:
        inputs.append(SRC / "imt_counts.py")
    digest = hashlib.sha256((sys.platform + platform.machine()).encode())
    for path in inputs:
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    directory.mkdir(parents=True, exist_ok=True)
    binary = directory / ("imt-recursion-" + digest.hexdigest())
    if not binary.is_file():
        with (directory / "build.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not binary.is_file():
                print("Building the pinned LeanVM prover for this checkout…", file=sys.stderr, flush=True)
                with tempfile.TemporaryDirectory(dir=directory) as scratch:
                    work = Path(scratch)
                    build(work / "src", checkout, work / "target", masked, variable_count, babybear, round_bits)
                    (work / "target/release/imt-recursion").replace(binary)
    print(binary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, help="pinned Git object source, such as ../leanVM")
    parser.add_argument("--masked-guest",type=Path,help="trusted subroutine generated by cargo masked-oracle build-guest")
    parser.add_argument("--variable-count", action="store_true", help="use the recursive program for canonical unequal subtree sizes")
    parser.add_argument("--babybear", type=Path, help="locally generated BabyBear record verifier kernels")
    parser.add_argument("--round-bits", type=int, choices=(125,128), default=125, help="LeanVM per-message target for the record guest")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--work", type=Path, help="fresh directory for the specialized prover")
    mode.add_argument("--cached", type=Path, help="reuse the specialized CLI executable across runs")
    args = parser.parse_args()
    if args.round_bits == 128 and args.babybear is None:
        parser.error("the 128-bit round profile requires the BabyBear record guest")
    if args.babybear is not None:
        if args.masked_guest is not None:
            parser.error("select one client proof program")
        args.variable_count = True
    with tempfile.TemporaryDirectory() as scratch:
        kernels = None
        if args.babybear is not None:
            kernels = Path(scratch)
            snapshot_babybear(args.babybear, kernels)
        if args.cached:
            cached(args.cached.resolve(), args.checkout, args.masked_guest, args.variable_count, kernels, args.round_bits)
        else:
            build(args.work.resolve(), args.checkout, masked=args.masked_guest, variable_count=args.variable_count, babybear=kernels, round_bits=args.round_bits)


if __name__ == "__main__":
    main()
