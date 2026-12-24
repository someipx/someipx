#!/usr/bin/env python3
"""Verify default stderr SDK logging, explicit daemon rotating files, and runtime log control."""
from log_record import parse_record
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONSUMER = ROOT / "target/debug/examples/application_consumer"
DAEMON = ROOT / "target/debug/someipxd"
CTL = ROOT / "target/debug/someipxctl"


def parse_sdk_stderr(stderr_bytes):
    records = []
    for line in stderr_bytes.decode("utf-8", errors="replace").splitlines():
        try:
            records.append(parse_record(line))
        except ValueError:
            pass
    return records


def main():
    with tempfile.TemporaryDirectory(prefix="sx-app-log-") as tmp:
        directory = Path(tmp)
        config = directory / "app.toml"
        endpoint = directory / "daemon.sock"
        secret = "NEVER_RECORD_PRIVATE_CONFIG"

        def run_consumer(extra_env=None):
            env = dict(os.environ)
            if extra_env:
                env.update(extra_env)
            result = subprocess.run(
                [str(CONSUMER), str(endpoint), str(config)],
                env=env,
                capture_output=True,
                timeout=5,
            )
            assert result.returncode != 0, result
            assert secret.encode() not in result.stderr
            return result

        # 1. Default SDK logging goes straight to stderr with zero local files created.
        config.write_text(f"schema_version=1\n[sdk]\ncontrol_timeout_ms='{secret}'\n")
        res = run_consumer()
        records = parse_sdk_stderr(res.stderr)
        assert any(
            r["target"] == "sdk.config"
            and str(config) in r["text"]
            and "control_timeout_ms" in r["text"]
            for r in records
        ), records
        assert not list(directory.glob("*.log")), list(directory.glob("*.log"))

        # SOMEIPX_LOG=off suppresses default stderr records cleanly.
        muted = run_consumer({"SOMEIPX_LOG": "off"})
        assert not parse_sdk_stderr(muted.stderr), muted.stderr

        # Pre-attach diagnosis distinguishes missing socket vs stalled Attach timeout.
        config.write_text("schema_version=1\n")
        res = run_consumer()
        entries = parse_sdk_stderr(res.stderr)
        assert any(r["target"] == "sdk.ipc" and "io=NotFound" in r["text"] for r in entries), entries
        assert any(
            r["target"] == "sdk.connect"
            and "stage=connect_control" in r["text"]
            and "business-consumer" in r["text"]
            for r in entries
        ), entries

        config.write_text("schema_version=1\n[sdk]\ncontrol_timeout_ms=200\n")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(endpoint))
            listener.listen(1)
            res = run_consumer()
        stalled = parse_sdk_stderr(res.stderr)
        assert any(
            r["target"] == "sdk.connect" and "stage=attach " in r["text"] + " "
            for r in stalled
        ), stalled
        assert any("error=Timeout" in r["text"] for r in stalled), stalled

        # 2. Invalid [logging] TOML options (and retired --log-* CLI flags) fail visibly before binding IPC.
        for idx, bad_toml in enumerate([
            'schema_version = 1\n[logging]\nmax_bytes = 65536\n',
            'schema_version = 1\n[logging]\nkeep_files = 2\n',
            f'schema_version = 1\n[logging]\nfile = "{directory / "bad.log"}"\nmax_bytes = 1024\n',
            f'schema_version = 1\n[logging]\nfile = "{directory / "bad.log"}"\nkeep_files = 0\n',
            'schema_version = 1\n[logging]\nlevel = "bogus"\n',
            'schema_version = 1\n[logging]\nrate_limit = "0/500ms"\n',
        ]):
            bad_cfg = directory / f"bad-log-{idx}.toml"
            bad_cfg.write_text(bad_toml)
            bad_sock = directory / "bad.sock"
            out = subprocess.run(
                [str(DAEMON), "--socket", str(bad_sock), "--config", str(bad_cfg)],
                capture_output=True,
                text=True,
                timeout=5,
            )
            assert out.returncode != 0 and not bad_sock.exists(), (bad_toml, out)
        # Retired CLI flag must be rejected.
        retired = subprocess.run(
            [str(DAEMON), "--socket", str(directory / "retired.sock"), "--log-level", "debug"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert retired.returncode != 0, retired

        # 3. Unified [logging] TOML with file, max_bytes, keep_files, and rate_limit rotates cleanly.
        log = directory / "daemon.log"
        for suffix, value in [("", b"A"), (".1", b"B"), (".2", b"C")]:
            Path(str(log) + suffix).write_bytes(value * 65536)

        def start_daemon(sock_path, log_toml):
            cfg_file = sock_path.with_suffix(".toml")
            cfg_file.write_text(log_toml)
            child = subprocess.Popen(
                [str(DAEMON), "--socket", str(sock_path), "--allow-unconfigured", "--config", str(cfg_file)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            for _ in range(200):
                if sock_path.exists():
                    return child
                assert child.poll() is None, child.stderr.read()
                time.sleep(0.01)
            child.kill()
            raise AssertionError("daemon socket did not appear")

        sock = directory / "rot.sock"
        daemon = start_daemon(
            sock,
            f'schema_version = 1\n[logging]\nfile = "{log}"\nmax_bytes = 65536\nkeep_files = 3\n',
        )
        try:
            # 4. Runtime dynamic log level via someipxctl (including timed auto-revert and reset).
            def status():
                out = subprocess.check_output(
                    [str(CTL), "--socket", str(sock), "status"], text=True, timeout=5
                )
                return json.loads(out)["Ok"]["Snapshot"]["value"]

            assert status()["logging"]["level"] == "info"
            assert status()["logging"]["rate_limit"] == {
                "protocol": "20/500ms",
                "data": "10/1000ms",
            }, status()["logging"]

            subprocess.run(
                [
                    str(CTL),
                    "--socket",
                    str(sock),
                    "log",
                    "level",
                    "warn",
                    "--filter",
                    "runtime.diagnostics=debug",
                ],
                check=True,
                capture_output=True,
                timeout=5,
            )
            snap = status()
            assert snap["logging"]["level"] == "warn", snap["logging"]
            assert snap["logging"]["filters"] == {"runtime.diagnostics": "debug"}, snap["logging"]

            # Temporary rate-limit override auto-reverts after duration elapses.
            subprocess.run(
                [
                    str(CTL),
                    "--socket",
                    str(sock),
                    "log",
                    "rate-limit",
                    "off",
                    "--duration",
                    "1",
                ],
                check=True,
                capture_output=True,
                timeout=5,
            )
            assert status()["logging"]["rate_limit"] == {
                "protocol": "off",
                "data": "off",
            }
            deadline = time.monotonic() + 4.0
            while status()["logging"]["rate_limit"]["protocol"] != "20/500ms":
                assert time.monotonic() < deadline, status()["logging"]
                time.sleep(0.05)

            # Temporary level override auto-reverts after duration elapses.
            subprocess.run(
                [str(CTL), "--socket", str(sock), "log", "level", "trace", "--duration", "1"],
                check=True,
                capture_output=True,
                timeout=5,
            )
            assert status()["logging"]["level"] == "trace"
            deadline = time.monotonic() + 4.0
            while status()["logging"]["level"] != "info":
                assert time.monotonic() < deadline, status()["logging"]
                time.sleep(0.05)

            # Manual level + rate-limit overrides + unified reset.
            subprocess.run(
                [str(CTL), "--socket", str(sock), "log", "level", "debug"],
                check=True,
                capture_output=True,
                timeout=5,
            )
            subprocess.run(
                [
                    str(CTL),
                    "--socket",
                    str(sock),
                    "log",
                    "rate-limit",
                    "protocol=50/200ms,data=off",
                ],
                check=True,
                capture_output=True,
                timeout=5,
            )
            snap = status()
            assert snap["logging"]["level"] == "debug"
            assert snap["logging"]["rate_limit"] == {
                "protocol": "50/200ms",
                "data": "off",
            }
            subprocess.run(
                [str(CTL), "--socket", str(sock), "log", "reset"],
                check=True,
                capture_output=True,
                timeout=5,
            )
            snap = status()
            assert snap["logging"]["level"] == "info"
            assert snap["logging"]["rate_limit"] == {
                "protocol": "20/500ms",
                "data": "10/1000ms",
            }
        finally:
            daemon.send_signal(signal.SIGINT)
            assert daemon.wait(timeout=5) == 0

        assert Path(str(log) + ".1").read_bytes() == b"A" * 65536
        assert Path(str(log) + ".2").read_bytes() == b"B" * 65536
        assert not Path(str(log) + ".3").exists()
        assert any("async runtime ready:" in line for line in log.read_text().splitlines())

        # keep_files=1 truncates in place without creating .1 archives.
        log_one = directory / "single.log"
        log_one.write_bytes(b"X" * 65536)
        sock_one = directory / "one.sock"
        daemon_one = start_daemon(
            sock_one,
            f'schema_version = 1\n[logging]\nfile = "{log_one}"\nmax_bytes = 65536\nkeep_files = 1\n',
        )
        daemon_one.send_signal(signal.SIGINT)
        assert daemon_one.wait(timeout=5) == 0
        assert not Path(str(log_one) + ".1").exists()
        assert log_one.stat().st_size <= 65536
        assert any("async runtime ready:" in line for line in log_one.read_text().splitlines())

        print(
            "PASS unified logging: default stderr, SOMEIPX_LOG filter, redaction, pre-attach diagnosis, explicit file rotation and runtime someipxctl log level/reset"
        )


if __name__ == "__main__":
    main()
