#!/usr/bin/env python3
"""Reconstruct SDK startup failures from local files, without a live daemon."""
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


def main():
    with tempfile.TemporaryDirectory(prefix="sx-app-log-") as tmp:
        directory = Path(tmp)
        logdir = directory / "device-logs"
        log = logdir / "app-application_consumer.log"
        archive = log.with_suffix(".log.1")
        policy = directory / "config/someipx/logging.toml"
        policy.parent.mkdir(parents=True)
        env = dict(os.environ, XDG_CONFIG_HOME=str(policy.parents[1]), XDG_STATE_HOME=str(directory / "state"))
        def configure(path=logdir, keep=3):
            policy.write_text(f'[logging]\ndirectory={json.dumps(str(path))}\nmax_file_bytes=65536\nkeep_files={keep}\n')
        config = directory / "app.toml"
        endpoint = directory / "daemon.sock"
        secret = "NEVER_RECORD_PRIVATE_CONFIG"

        def run():
            result = subprocess.run(
                [str(CONSUMER), str(endpoint), str(config)],
                env=env,
                capture_output=True, timeout=5,
            )
            assert result.returncode != 0, result
            return result

        def records():
            text = log.read_text()
            assert secret not in text
            return [parse_record(line) for line in text.splitlines()]

        # Fail visibly if a deployment explicitly requested an unusable path.
        run()
        assert (directory / "state/someipx/log/app-application_consumer.log").is_file()
        blocked = directory / "not-a-directory"
        blocked.touch()
        configure(blocked)
        result = run()
        assert str(blocked).encode() in result.stderr, result.stderr
        for option in ["keep_files=0", "max_file_bytes=1", 'directory="relative"', "unknown=true"]:
            policy.write_text("[logging]\n"+option+"\n")
            assert str(policy).encode() in run().stderr
        configure()
        run()
        for suffix, value in [("", b"A"), (".1", b"B"), (".2", b"C")]:
            Path(str(log)+suffix).write_bytes(value * 65536)
        config.write_text(f"schema_version=1\n[sdk]\ncontrol_timeout_ms='{secret}'\n")
        run()
        assert any(r["target"] == "sdk.config" and str(config) in r["text"]
                   and "control_timeout_ms" in r["text"] for r in records())
        assert archive.read_bytes() == b"A" * 65536
        assert Path(str(log)+".2").read_bytes() == b"B" * 65536
        assert not Path(str(log)+".3").exists()

        config.write_text("schema_version=1\n")
        run()
        entries = records()
        assert entries[0]["target"] == "sdk.config"  # Restart preserved earlier records.
        assert any(r["target"] == "sdk.ipc" and "io=NotFound" in r["text"] for r in entries)
        assert any(r["target"] == "sdk.connect" and "stage=connect_control" in r["text"]
                   and "business-consumer" in r["text"] for r in entries)

        # An existing listener that doesn't finish Attach is a different failure.
        config.write_text("schema_version=1\n[sdk]\ncontrol_timeout_ms=200\n")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(endpoint))
            listener.listen(1)
            run()
        stalled = records()[len(entries):]
        assert any(r["target"] == "sdk.connect" and "stage=attach " in r["text"] + " " for r in stalled), stalled
        assert any("error=Timeout" in r["text"] for r in stalled), stalled
        # Two instances of the same executable must never rotate one another's file.
        # Killing the first must free its slot, even though its lock file remains.
        first = logdir / "someipxd.log"
        second = logdir / "someipxd~2.log"
        first.write_bytes(b"first".ljust(65536, b"."))
        second.write_bytes(b"second".ljust(65536, b"."))
        daemons = []
        def start_daemon(name, logfile):
            ipc = directory / name
            child = subprocess.Popen([str(ROOT / "target/debug/someipxd"), "--socket", str(ipc)], env=env)
            daemons.append(child)
            for _ in range(200):
                try:
                    if ipc.exists() and str(ipc).encode() in logfile.read_bytes():
                        return child
                except FileNotFoundError:
                    pass  # Startup rotation renames the full file before reopening it.
                assert child.poll() is None
                time.sleep(.01)
            raise AssertionError("daemon socket did not appear")

        try:
            one = start_daemon("one.sock", first)
            two = start_daemon("two.sock", second)
            one.kill()
            one.wait(timeout=5)
            again = start_daemon("again.sock", first)
            again.send_signal(signal.SIGINT)
            assert again.wait(timeout=5) == 0
            two.send_signal(signal.SIGINT)
            assert two.wait(timeout=5) == 0
            assert first.with_suffix(".log.1").read_bytes().startswith(b"first")
            assert second.with_suffix(".log.1").read_bytes().startswith(b"second")
            assert "again.sock" in first.read_text() and "two.sock" not in first.read_text()
            assert "two.sock" in second.read_text() and "again.sock" not in second.read_text()
            assert not (logdir / "someipxd~3.log").exists()
        finally:
            for child in daemons:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
        configure(keep=1)
        log.write_bytes(b"X" * 65536)
        run()
        assert not list(logdir.glob(log.name+".[0-9]*"))
        assert records() and log.stat().st_size <= 65536
        print("PASS Rust automatic log: defaults, invalid policy, three-file rotation, keep one, redaction, pre-attach diagnosis, simultaneous daemons and crash restart")


if __name__ == "__main__":
    main()
