#!/usr/bin/env python3
"""Measure Kavrix CLI startup latency without touching vault state.

Every measured invocation is read-only (help/version). The script reports
median, p95 and min wall-clock milliseconds over a configurable number of
iterations. It deliberately does not create a vault, unlock a profile, or read
a secret; authenticated workflow measurements belong in the repository test
harness with synthetic fixtures.
"""

from __future__ import annotations

import argparse
import statistics
import subprocess
import time


def measure(binary: str, args: list[str], iterations: int) -> tuple[float, float, float]:
    samples: list[float] = []
    for _ in range(iterations):
        started = time.perf_counter()
        subprocess.run(
            [binary, *args],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        samples.append((time.perf_counter() - started) * 1000.0)
    samples.sort()
    p95_index = max(0, min(len(samples) - 1, int(len(samples) * 0.95) - 1))
    return statistics.median(samples), samples[p95_index], samples[0]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="target/release/kavrix")
    parser.add_argument("--iterations", type=int, default=20)
    options = parser.parse_args()
    commands = [
        ["--help"],
        ["--version"],
        ["project", "--help"],
        ["env", "--help"],
        ["run", "--help"],
        ["doctor", "--help"],
    ]
    print(f"binary={options.binary} iterations={options.iterations}")
    print(f"{'command':24s} {'median_ms':>10s} {'p95_ms':>10s} {'min_ms':>10s}")
    for args in commands:
        median, p95, minimum = measure(options.binary, args, options.iterations)
        label = " ".join(args)
        print(f"{label:24s} {median:10.2f} {p95:10.2f} {minimum:10.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
