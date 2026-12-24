#!/usr/bin/env python3
"""Alternate stacks or Quion builds in fresh processes, saving all samples in benchmark JSONL format."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def run_group(binary, scenario, stack, trials, path):
    env = dict(os.environ, QUION_COMPARE_STACK=stack, QUION_COMPARE_SCENARIO=scenario,
               QUION_COMPARE_TRIALS=str(trials), QUION_COMPARE_TRIAL_OUTPUT=str(path))
    subprocess.run([binary], env=env, check=True, stdout=subprocess.DEVNULL)
    results = {}
    for line in path.read_text().splitlines():
        row = json.loads(line)
        key = row["benchmark"], row["stack"], row["metric"]
        if key in results or row["stack"] != stack or len(row["samples"]) != trials:
            raise ValueError(f"unexpected result for {scenario} ({stack}): {row}")
        results[key] = row["samples"]
    if not results:
        raise ValueError(f"no samples for {scenario} ({stack})")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="compiled compare_quinn executable")
    parser.add_argument("--baseline-binary", type=Path,
                        help="compare this Quion build with an earlier one instead of Quinn")
    parser.add_argument("scenarios", nargs="+", help="individual QUION_COMPARE_SCENARIO values")
    parser.add_argument("--rounds", type=int, default=6, help="even number of groups per stack")
    parser.add_argument("--trials", type=int, default=3, help="trials per group")
    parser.add_argument("--pause-ms", type=int, default=0, help="pause before each process")
    args = parser.parse_args()
    if args.rounds < 2 or args.rounds % 2 or args.trials < 1 or args.pause_ms < 0:
        parser.error("use positive even rounds, positive trials and a nonnegative pause")
    if "all" in args.scenarios or len(set(args.scenarios)) != len(args.scenarios):
        parser.error("specify distinct individual scenarios")
    candidate = (args.binary.resolve(), "quion", "quion")
    if args.baseline_binary:
        reference = (args.baseline_binary.resolve(), "quion", "quion-baseline")
    else:
        reference = (args.binary.resolve(), "quinn", "quinn")
    samples = {}
    with tempfile.TemporaryDirectory() as directory:
        for scenario in args.scenarios:
            expected = None
            for group in range(args.rounds):
                order = (candidate, reference) if group % 2 == 0 else (reference, candidate)
                for binary, stack, label in order:
                    if args.pause_ms:
                        time.sleep(args.pause_ms / 1000)
                    path = Path(directory).resolve() / "trial.jsonl"
                    rows = run_group(binary, scenario, stack, args.trials, path)
                    path.unlink()
                    metrics = {(name, metric) for name, _, metric in rows}
                    if expected is not None and metrics != expected:
                        raise ValueError(f"inconsistent metrics for {scenario} ({label})")
                    expected = metrics
                    for (name, _, metric), values in rows.items():
                        samples.setdefault((name, label, metric), []).extend(values)
    for (benchmark, stack, metric), values in samples.items():
        if len(values) != args.rounds * args.trials:
            raise ValueError(f"inconsistent sample count for {benchmark} ({stack}, {metric})")
        print(json.dumps(dict(benchmark=benchmark, stack=stack, metric=metric, samples=values)))


if __name__ == "__main__":
    main()
