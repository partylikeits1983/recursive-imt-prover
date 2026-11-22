"""Aggregate fresh experimental leanVM hiding proofs for synthetic IMT records."""

import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

from benchmark import host_command, print_line, run_batch

ADAPTER = Path(__file__).resolve().parent
REPO = ADAPTER.parents[1]
RECORD_BYTES = 96
UPSTREAM = "https://github.com/leanEthereum/leanVM.git"
PIN = (ADAPTER / "upstream-revision").read_text().strip()


def prepare_toolchain(cache):
    files = [ADAPTER / name for name in (
        "upstream-revision", "prepare.sh", "guest.rs", "host.rs", "eight-lanes.patch", "salted-rows.patch",
    )]
    files.extend([REPO / "crates/imt-common/src/tree.rs", REPO / "rust-toolchain.toml"])
    key = hashlib.sha256(f"{sys.platform}:{platform.machine()}".encode())
    for path in files:
        key.update(hashlib.sha256(path.read_bytes()).digest())
    cache.mkdir(parents=True, exist_ok=True)
    checkout = cache / key.hexdigest()
    with (cache / "build.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not checkout.is_dir():
            print(f"Building the pinned leanVM toolchain at {PIN}", file=sys.stderr, flush=True)
            with tempfile.TemporaryDirectory(dir=cache) as scratch:
                source = Path(scratch) / "leanvm"
                subprocess.run(["git", "init", "--quiet", source], check=True)
                subprocess.run(["git", "fetch", "--quiet", "--depth=1", UPSTREAM, PIN],
                               cwd=source, check=True)
                subprocess.run(["git", "checkout", "--quiet", "--detach", "FETCH_HEAD"],
                               cwd=source, check=True)
                subprocess.run([ADAPTER / "prepare.sh", source, "--salted-rows"], stdout=sys.stderr, check=True)
                source.rename(checkout)
    return checkout


def count_records(path):
    count, remainder = divmod(path.stat().st_size, RECORD_BYTES)
    if remainder or not 1 <= count <= 64:
        raise ValueError("records must contain 1 to 64 complete 96-byte entries")
    return count


def check_tree_version(directory, profile):
    if profile == "plain":
        return  # The native tree pins the plain leaf mode during verification.
    with (directory / "parent.lvm").open("rb") as proof:
        if proof.read(6) != b"LVMT" + (21).to_bytes(2, "little"):
            raise ValueError(f"saved parent has the wrong wire version for --profile {profile}")


def main():
    parser = argparse.ArgumentParser(prog="cargo prove-leanvm-zk", description=__doc__)
    parser.add_argument("action", choices=("prove", "verify"), default="prove", nargs="?")
    parser.add_argument("-n", "--batch-size", "--clients", dest="clients", type=int, choices=range(1, 65), metavar="1..64",
                        help="number of clients, defaults to 2 when proving")
    parser.add_argument("-j", "--jobs", type=int, default=1, choices=range(1, 65), metavar="1..64",
                        help="maximum simultaneous proofs, defaults to 1")
    parser.add_argument("--threads", type=int, default=4, choices=range(1, 65), metavar="1..64",
                        help="total prover thread budget, defaults to 4")
    parser.add_argument("--profile", choices=("hiding", "plain"), default="hiding",
                        help="leaf proof mode, defaults to experimental hiding")
    parser.add_argument("-o", "--out", type=Path, help="new output directory when proving, required for verification")
    parser.add_argument("--verify", action="store_true", help="verify a saved proof from --out")
    parser.add_argument("--keep", action="store_true", help="save proofs in the directory supplied with --out")
    parser.add_argument("--verbose", action="store_true", help="show the native protocol and stage logs")
    parser.add_argument("--records", type=Path, help="independently expected ordered records for verification")
    parser.add_argument("--checkout", type=Path, help="use a trusted local toolchain built for the selected profile")
    parser.add_argument("--print-isa", action="store_true", help="print the local recursive verifier ISA source path")
    args = parser.parse_args()

    verifying = args.verify or args.action == "verify"
    if args.keep and (verifying or args.out is None):
        parser.error("--keep is used when proving with --out")

    if verifying:
        if args.out is None:
            parser.error("verify requires --out")
        directory = args.out.resolve()
        check_tree_version(directory, args.profile)
        records = args.records.resolve() if args.records else directory / "records.bin"
        count = count_records(records)
        if args.clients is not None and count != args.clients:
            parser.error("--clients differs from the number of expected records")
    elif args.records is not None:
        parser.error("--records is only used by verify")
    elif args.out is not None and args.out.exists():
        parser.error("proving requires a new --out directory")

    run_dir = REPO / "run"
    checkout = args.checkout.resolve() if args.checkout else prepare_toolchain(run_dir / "native-zk-toolchain")
    if args.print_isa:
        print(checkout / "crates/leanvm_core/src/rec/table.rs")
        return
    if verifying:
        command = host_command(checkout, "verify", directory, count, args.threads, args.profile, 1, 1)
        subprocess.run([*command, records], input="go\n", text=True, check=True,
                       stdout=None if args.verbose else subprocess.DEVNULL)
        print(f"Verified {count} clients in one aggregate at {directory / 'parent.lvm'}")
        return

    count = args.clients or 2
    if args.out is None:
        run_dir.mkdir(exist_ok=True)
        directory = Path(tempfile.mkdtemp(prefix="native-zk-", dir=run_dir))
    else:
        directory = args.out.resolve()
        directory.mkdir(parents=True)
    render_tree = not args.verbose and os.environ.get("IMT_ZK_RENDER_TREE") == "1"
    with (directory / "stages.log").open("w", buffering=1) as stages:
        def report(label, line):
            print(f"[{label}] {line}", file=stages)
            if render_tree:
                print(f"@tree\tline\t{label}\t{line}", flush=True)
            else:
                print_line(label, line)

        if render_tree:
            print(f"@tree\tbegin\t{count}\t{args.profile}", flush=True)
        else:
            print(f"Generating {count} synthetic client proofs with the {args.profile} profile", flush=True)
        seconds = run_batch(checkout, directory, count, args.threads, args.profile, 1, 1, report=report, jobs=args.jobs)
        check_tree_version(directory, args.profile)
        if render_tree:
            print("@tree\tfinish", flush=True)
    if args.verbose:
        print(f"verified_aggregation_seconds={seconds:.3f}")
    print(f"Verified {count} clients in one aggregate in {seconds:.3f} s from proof receipt")
    print(f"Saved {directory / 'parent.lvm'}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        if os.environ.get("IMT_ZK_RENDER_TREE") == "1":
            print(f"@tree\terror\t{error}", flush=True)
            sys.exit(1)
        sys.exit(str(error))
