#!/usr/bin/env python3
"""Run isolated integration scripts in parallel and timing/netns-sensitive ones serially."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from pathlib import Path
import shlex
import subprocess
import sys
import threading
import time


def default_jobs():
    raw = os.environ.get("SOMEIPX_TEST_JOBS", "").strip()
    if raw:
        try:
            jobs = int(raw)
        except ValueError:
            raise SystemExit(f"Invalid SOMEIPX_TEST_JOBS={raw!r}: expected positive integer")
        if jobs < 1:
            raise SystemExit(f"Invalid SOMEIPX_TEST_JOBS={raw!r}: must be >= 1")
        return jobs
    return min(max(os.cpu_count() or 1, 1), 6)


def test_label(spec):
    parts = shlex.split(spec)
    stem = Path(parts[0]).stem
    extra = " ".join(parts[1:])
    return f"{stem} {extra}".strip() if extra else stem


def safe_dir_name(label):
    return "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in label)


def build_env(log_root, label):
    env = dict(os.environ)
    if log_root is not None:
        base = log_root / safe_dir_name(label)
        config_dir = base / "config" / "someipx"
        config_dir.mkdir(parents=True, exist_ok=True)
        (config_dir / "logging.toml").write_text(f'[logging]\ndirectory="{base}"\n')
        env["XDG_CONFIG_HOME"] = str(base / "config")
    return env


def run_one(spec, log_root, abort):
    if abort.is_set():
        return None
    label = test_label(spec)
    cmd = [sys.executable, *shlex.split(spec)]
    env = build_env(log_root, label)
    start = time.monotonic()
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    elapsed = time.monotonic() - start
    return label, proc.returncode, elapsed, proc.stdout, proc.stderr


def report_failure(label, returncode, elapsed, stdout, stderr, log_root):
    sys.stderr.write(f"FAIL {label} (exit={returncode}, {elapsed:.2f}s)\n")
    if stdout:
        sys.stderr.write(f"--- stdout ({label}) ---\n{stdout}\n")
    if stderr:
        sys.stderr.write(f"--- stderr ({label}) ---\n{stderr}\n")
    if log_root is not None:
        sys.stderr.write(f"Test logs: {log_root / safe_dir_name(label)}\n")
    sys.stderr.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=default_jobs())
    parser.add_argument("--log-root", type=Path, default=None)
    parser.add_argument("--parallel", nargs="*", default=[])
    parser.add_argument("--serial", nargs="*", default=[])
    args = parser.parse_args()
    if args.jobs < 1:
        raise SystemExit("--jobs must be >= 1")

    wall_start = time.monotonic()
    timings = []
    abort = threading.Event()
    failed = False

    if args.parallel:
        print(
            f"Running {len(args.parallel)} integration scripts with jobs={args.jobs}...",
            flush=True,
        )
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futures = [
                pool.submit(run_one, spec, args.log_root, abort)
                for spec in args.parallel
            ]
            for fut in as_completed(futures):
                result = fut.result()
                if result is None:
                    continue
                label, rc, elapsed, stdout, stderr = result
                timings.append((elapsed, label))
                if rc == 0:
                    print(f"PASS {label} ({elapsed:.2f}s)", flush=True)
                else:
                    abort.set()
                    failed = True
                    report_failure(label, rc, elapsed, stdout, stderr, args.log_root)
        if failed:
            return 1

    if args.serial:
        print(
            f"Running {len(args.serial)} serial integration scripts...",
            flush=True,
        )
        for spec in args.serial:
            result = run_one(spec, args.log_root, abort)
            label, rc, elapsed, stdout, stderr = result
            timings.append((elapsed, label))
            if rc == 0:
                print(f"PASS {label} ({elapsed:.2f}s)", flush=True)
            else:
                report_failure(label, rc, elapsed, stdout, stderr, args.log_root)
                return 1

    wall = time.monotonic() - wall_start
    slowest = ", ".join(
        f"{label}={elapsed:.1f}s" for elapsed, label in sorted(timings, reverse=True)[:5]
    )
    print(
        f"PASS: {len(timings)} integration scripts completed in {wall:.1f}s (slowest: {slowest})",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
