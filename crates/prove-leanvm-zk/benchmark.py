"""Measure aggregate receipt through independent native verification."""

import argparse
import os
from pathlib import Path
from queue import Empty, Queue
import signal
import subprocess
from threading import Thread
from time import monotonic


def print_line(label, line):
    print(f"[{label}] {line}", flush=True)


class Worker:
    def __init__(self, cmd, label, directory, report, env=None):
        self.label = label
        self.report = report
        self.stderr = (directory / f"{label}.log").open("w")
        self.process = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.stderr,
            text=True, start_new_session=True, env=env,
        )
        self.lines = Queue()
        self.active = "startup"
        self.reader = Thread(target=self.read_lines, daemon=True)
        self.reader.start()

    def read_lines(self):
        for line in self.process.stdout:
            self.lines.put(line.rstrip())
        self.lines.put(None)

    def go(self):
        self.process.stdin.write("go\n")
        self.process.stdin.flush()

    def wait_for(self, marker, clock=None):
        while True:
            if clock is not None:
                clock.check(self)
            try:
                line = self.lines.get(timeout=0.025)
            except Empty:
                continue
            if line is None:
                status = self.process.wait()
                raise RuntimeError(f"{self.label} exited {status} before {marker}; see its log")
            if line.startswith("stage first_parent index="):
                self.active = "stage first_parent"
            elif line == "stage receive" or line.startswith(("stage merge depth=", "stage native_verify ")):
                self.active = line
            if clock is not None and line.startswith((
                "stage received", "stage first_parent_done", "stage merge_node_done",
                "stage merge_done", "stage saved", "stage verified",
            )):
                clock.completed = f"[{self.label}] {line}"
            self.report(self.label, line)
            if line.startswith(marker):
                if clock is not None:
                    clock.check(self)
                return monotonic()

    def kill(self):
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def close(self):
        self.process.wait()
        self.reader.join()
        self.process.stdin.close()
        self.process.stdout.close()
        self.stderr.close()

    def finish(self):
        if self.process.wait() != 0:
            raise RuntimeError(f"{self.label} failed; see its log")
        self.reader.join()
        while not self.lines.empty():
            line = self.lines.get_nowait()
            if line is not None:
                self.report(self.label, line)


class Clock:
    def __init__(self, report):
        self.report = report
        self.start = monotonic()
        self.slow = False
        self.completed = "setup"

    def check(self, worker):
        elapsed = monotonic() - self.start
        status = f"elapsed={elapsed:.3f} worker={worker.label} active={worker.active} last_completed={self.completed}"
        if elapsed >= 60:
            raise TimeoutError(f"60 s cap exceeded, {status}")
        if elapsed > 20 and not self.slow:
            self.report("clock", f"slow {status}")
            self.slow = True


def host_command(checkout, action, directory, count, threads, profile, leaf_rate, parent_rate):
    elf = checkout / "programs/imt-record/guest/target/riscv64im-unknown-none-elf/release/imt-record"
    host = checkout / "target/release/examples/imt_record"
    return [host, action, elf, str(count), str(threads), profile, str(leaf_rate), str(parent_rate), directory]


def run_batch(checkout, directory, count, threads, profile, leaf_rate, parent_rate,
              public_fixtures=False, report=print_line, jobs=1):
    def command(action):
        return host_command(checkout, action, directory, count, threads, profile, leaf_rate, parent_rate)

    env = os.environ.copy()
    env["IMT_BENCH_PROOF_JOBS"] = str(jobs)
    env.pop("IMT_BENCH_PUBLIC_FIXTURES", None)
    if public_fixtures:
        env["IMT_BENCH_PUBLIC_FIXTURES"] = "1"
    workers = []
    try:
        for action in ("verify", "prove"):
            worker = Worker(command(action), action, directory, report, env)
            workers.append(worker)
            worker.wait_for("ready")
        verifier, prover = workers
        leaves = Worker(command("leaves"), "leaves", directory, report, env)
        workers.append(leaves)
        leaves.wait_for("peak_rss_bytes=")
        leaves.finish()
        clock = Clock(report)
        prover.go()
        prover.wait_for("stage saved", clock)
        verifier.go()
        end = verifier.wait_for("stage verified", clock)
        for worker in (prover, verifier):
            worker.finish()
        return end - clock.start
    finally:
        for worker in workers:
            worker.kill()
        for worker in workers:
            worker.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("directory", type=Path, help="new benchmark output directory")
    parser.add_argument("-n", type=int, default=2, choices=range(1, 65), metavar="1..64")
    parser.add_argument("-j", type=int, default=4)
    parser.add_argument("--profile", default="hiding", choices=("plain", "hiding"))
    parser.add_argument("--public-fixtures", action="store_true", help="reuse public synthetic witnesses across profiles")
    parser.add_argument("--leaf-log-inv-rate", type=int, default=1)
    parser.add_argument("--parent-log-inv-rate", type=int, default=1)
    args = parser.parse_args()

    directory = args.directory.resolve()
    directory.mkdir()
    seconds = run_batch(args.checkout.resolve(), directory, args.n, args.j, args.profile,
                        args.leaf_log_inv_rate, args.parent_log_inv_rate, args.public_fixtures)
    print(f"verified_aggregation_seconds={seconds:.3f}")


if __name__ == "__main__":
    main()
