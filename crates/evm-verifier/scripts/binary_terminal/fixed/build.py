"""Build the pinned settlement tools in a fresh directory outside the prover workspace."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
RECURSION = HERE.parents[4] / "adapters/leanvm/recursion"
sys.path.insert(0, str(RECURSION))
from prepare import build, snapshot_babybear


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--checkout", type=Path, help="local source of the pinned LeanVM Git object")
    args = parser.parse_args()
    work = args.directory.resolve()
    with TemporaryDirectory() as temp:
        kernels = Path(temp)
        snapshot_babybear(RECURSION / "babybear-record-v1.zip", kernels)
        build(work, args.checkout, variable_count=True, babybear=kernels, round_bits=128)
    verifier = work / "crates/verifier/src"
    shutil.copyfile(HERE / "verifier.rs", verifier / "imt_fixed.rs")
    with (verifier / "lib.rs").open("a") as dest:
        dest.write("\npub mod imt_fixed;\n")
    shutil.copyfile(HERE / "openings.rs", work / "crates/experimental_prover/pcs/src/bin/imt-fixed-opening.rs")
    subprocess.run(
        ["cargo", "build", "--release", "--locked", "-p", "experimental_pcs", "--bin", "imt-fixed-opening"],
        cwd=work,
        check=True,
    )


if __name__ == "__main__":
    main()
