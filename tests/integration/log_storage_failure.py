#!/usr/bin/env python3
"""Real file-write errors must not stop RR, diagnostics or bounded shutdown.

RLIMIT_FSIZE applies only to child processes and creates EFBIG, not ENOSPC.
Linux additionally exercises /dev/full when the operating system provides it.
No disk is filled and no parent-process or system resource limit is changed.
"""
from log_record import parse_kv, parse_record
import argparse
import errno
import json
import os
import pathlib
import resource
import signal
import subprocess
import sys
import tempfile
import time

from ipc import recv, send
from lifecycle_health import connect
from network_smoke import ROOT, request


PRIVATE_PAYLOAD = b"PRIVATE_LOG_STORAGE_PAYLOAD_8319"
KEY = dict(domain="log-storage", service_id=4660, instance_id=1, major=1)


def limit_child_file_writes():
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))


def confirm_write_error(path, expected, limited):
    # Confirm the injection using an actual OS write with the same open mode
    # and child-process limit as FileSink, independently of logger counters.
    program = """
import errno, os, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
try:
    os.write(fd, b'probe')
except OSError as error:
    print(error.errno)
else:
    raise AssertionError('injected file write unexpectedly succeeded')
finally:
    os.close(fd)
"""
    result = subprocess.run(
        [sys.executable, "-c", program, str(path)],
        preexec_fn=limit_child_file_writes if limited else None,
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    assert int(result.stdout) == expected, (result.stdout, result.stderr)


def check_fifo_startup(directory):
    pipe = directory / "log.pipe"
    os.mkfifo(pipe)
    linked = directory / "linked-log.pipe"
    linked.symlink_to(pipe)
    # No reader used to leave startup blocked inside open(). With a reader,
    # descriptor validation must still reject the pipe (including a symlink).
    for has_reader in (False, True):
        reader = os.open(pipe, os.O_RDONLY | os.O_NONBLOCK) if has_reader else None
        try:
            for idx, output in enumerate((pipe, linked)):
                socket_path = directory / "fifo-rejected.sock"
                cfg_path = directory / f"fifo-{int(has_reader)}-{idx}.toml"
                cfg_path.write_text(f'schema_version = 1\n[logging]\nfile = "{output}"\n')
                result = subprocess.run(
                    [str(ROOT / "target/debug/someipxd"), "--socket", str(socket_path),
                     "--config", str(cfg_path)],
                    capture_output=True, timeout=3,
                )
                assert result.returncode != 0, (output, has_reader, result)
                assert str(output).encode() in result.stderr, result.stderr
                assert not socket_path.exists(), "invalid log path started IPC"
        finally:
            if reader is not None:
                os.close(reader)


def run_case(directory, name, log_path, limited, expected_errno):
    path = str(directory / (name + ".sock"))
    cfg_path = directory / (name + "-log.toml")
    cfg_path.write_text(f'schema_version = 1\n[logging]\nfile = "{log_path}"\n')
    daemon = subprocess.Popen(
        [str(ROOT / "target/debug/someipxd"), "--socket", path,
         "--workers", "2", "--allow-unconfigured",
         "--config", str(cfg_path)],
        preexec_fn=limit_child_file_writes if limited else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    apps = []
    shutdown_ms = None
    try:
        provider = connect(path, daemon)
        apps.append(provider)
        provider_session = request(provider, None, 1, {"Attach": {
            "name": "provider", "config": ""}})["Attached"]["session"]
        request(provider, provider_session, 2, {"RegisterMethod": {
            "service": KEY, "method": 1}})
        request(provider, provider_session, 3, {"Provide": {"service": KEY}})
        consumer = connect(path, daemon)
        apps.append(consumer)
        consumer_session = request(consumer, None, 1, {"Attach": {
            "name": "consumer", "config": ""}})["Attached"]["session"]
        request(consumer, consumer_session, 2, {"Use": {"service": KEY}})
        consumer_sequence, provider_sequence = 2, 3

        def consumer_command(command):
            nonlocal consumer_sequence
            consumer_sequence += 1
            return request(consumer, consumer_session, consumer_sequence, command)

        def snapshot():
            value = consumer_command("Snapshot")["Snapshot"]["value"]
            assert PRIVATE_PAYLOAD.decode() not in json.dumps(value)
            return value

        def wait_snapshot(condition):
            end = time.monotonic() + 5
            while True:
                value = snapshot()
                assert daemon.poll() is None, "logging error stopped the daemon"
                if condition(value):
                    return value
                assert time.monotonic() < end, value
                time.sleep(.01)

        def echo(payload):
            nonlocal consumer_sequence, provider_sequence
            consumer_sequence += 1
            operation = consumer_sequence
            send(consumer, dict(id=operation, session=consumer_session, command={
                "Call": dict(service=KEY, method=1, payload=list(payload),
                             timeout_ms=3000, fire_and_forget=False)}))
            while True:
                invocation = recv(provider).get("Event", {}).get("Invocation")
                if invocation:
                    break
            assert bytes(invocation["payload"]) == payload
            provider_sequence += 1
            request(provider, provider_session, provider_sequence, {"Reply": {
                "token": invocation["token"], "message_type": 128,
                "return_code": 0, "payload": invocation["payload"]}})
            while True:
                result = recv(consumer).get("Result", {})
                if result.get("id") == operation:
                    break
            response = result["result"]["Ok"]["Response"]
            assert response["message_type"] == 128 and response["return_code"] == 0
            assert bytes(response["payload"]) == payload

        if expected_errno is not None:
            wait_snapshot(lambda value: value["logging"]["io_errors"] > 0)
        for index in range(20):
            echo(PRIVATE_PAYLOAD + bytes([index]))
        echo(PRIVATE_PAYLOAD + bytes(range(256)) * 256)
        # Business input must also stay private on operation-error log paths.
        consumer_sequence += 1
        send(consumer, dict(id=consumer_sequence, session=consumer_session, command={
            "Call": dict(service=KEY, method=99, payload=list(PRIVATE_PAYLOAD),
                         timeout_ms=3000, fire_and_forget=False)}))
        while True:
            rejected = recv(consumer).get("Result", {})
            if rejected.get("id") == consumer_sequence:
                break
        assert rejected["result"]["Err"]["code"] == "Unavailable", rejected
        if expected_errno is None:
            # Field diagnosis from the ordinary file alone, at the default level,
            # before the first Snapshot or ctl connection. The sink is async.
            end = time.monotonic() + 5
            while True:
                lines = log_path.read_bytes().split(b"\n")[:-1]  # complete records only
                failures = [parse_kv(r["text"]) for r in map(parse_record, lines)
                            if r["target"] == "runtime.failure" and r["level"] == "WARN"]
                if any(f.get("reason") == "no_handler" and
                       f.get("domain") == KEY["domain"] and
                       f.get("svc") == f"0x{KEY['service_id']:04x}" and
                       f.get("inst") == f"0x{KEY['instance_id']:04x}" and
                       f.get("major") == str(KEY["major"]) and
                       f.get("method") == "0x0063" and
                       f.get("operation") == str(consumer_sequence) for f in failures):
                    break
                assert time.monotonic() < end, failures
                time.sleep(.01)
        final = wait_snapshot(lambda value: value["logging"]["queued"] == 0)
        assert final["alive"] and final["core_ready"] and not final["stopping"]
        assert final["pending_calls"] == 0
        assert all(task["state"] == "running" and not task["stale"]
                   for task in final["health"]["tasks"])
        if expected_errno is None:
            assert final["logging"]["written"] > 0 and final["logging"]["io_errors"] == 0
        else:
            assert final["logging"]["io_errors"] > 0
            assert final["logging"]["written"] == 0

        fault = final['recent_failures'][-1]['details']
        assert (fault['call']['service'], fault['call']['method'], fault['reason']) == (KEY,99,'no_handler'), fault
        cli = subprocess.run(
            [str(ROOT / "target/debug/someipxctl"), "--socket", path, "status"],
            capture_output=True, text=True, timeout=5, check=True,
        )
        assert PRIVATE_PAYLOAD.decode() not in cli.stdout
        cli_status = json.loads(cli.stdout)["Ok"]["Snapshot"]["value"]
        assert cli_status["alive"] and cli_status["core_ready"]
        if expected_errno is not None:
            assert cli_status["logging"]["io_errors"] > 0
        # Run RR again after an independent CLI process used the control path.
        echo(PRIVATE_PAYLOAD)
        result = dict(case=name, injected_errno=expected_errno, rr_calls=22, rejected_calls=1,
                      logging=final["logging"], cli_status=True, core_ready=True)
    finally:
        for app in apps:
            app.close()
        started = time.monotonic()
        if daemon.poll() is None:
            daemon.send_signal(signal.SIGINT)
        try:
            stdout, stderr = daemon.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.communicate()
            raise
        shutdown_ms = (time.monotonic() - started) * 1000
        assert PRIVATE_PAYLOAD not in stdout + stderr
        assert not pathlib.Path(path).exists(), "IPC listener was not cleaned up"
    assert daemon.returncode == (0 if expected_errno is None else 1), (
        name, daemon.returncode, stdout, stderr)
    result["shutdown_ms"] = shutdown_ms
    result["shutdown_exit_code"] = daemon.returncode
    if log_path.is_file():
        content = log_path.read_bytes()
        assert PRIVATE_PAYLOAD not in content
        if limited:
            assert content == b"", "zero-length child limit allowed a file write"
        else:
            records = [parse_record(line) for line in content.splitlines()]
            keys = {"time", "mono_ms", "pid", "tid", "level", "target", "text"}
            assert records and all(set(r) in (keys, keys | {"thread"}) for r in records)
            assert all(r["pid"] == daemon.pid and r["tid"] > 0 for r in records)
            assert any("daemon stopped resources_released=true" in record["text"]
                       for record in records)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=pathlib.Path)
    args = parser.parse_args()
    original_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
    with tempfile.TemporaryDirectory(prefix="sx-log-storage-") as temporary:
        directory = pathlib.Path(temporary)
        check_fifo_startup(directory)
        confirm_write_error(directory / "probe.log", errno.EFBIG, True)
        results = [
            run_case(directory, "normal", directory / "normal.log", False, None),
            run_case(directory, "file-size-limit", directory / "limited.log", True, errno.EFBIG),
        ]
        full = pathlib.Path("/dev/full")
        if sys.platform.startswith("linux") and full.exists():
            confirm_write_error(full, errno.ENOSPC, False)
            results.append(run_case(directory, "dev-full", full, False, errno.ENOSPC))
    assert resource.getrlimit(resource.RLIMIT_FSIZE) == original_limit
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(dict(results=results,
            scope="Local file-write failures; EFBIG is not a full-disk ENOSPC test"), indent=2) + "\n")
    print("PASS FIFO log paths rejected without blocking; normal/file-write-failure logging; "
          "22 RR calls per case, CLI diagnostics, "
          "payload privacy and bounded error-reporting shutdown; cases=" +
          ",".join(result["case"] for result in results))


if __name__ == "__main__":
    main()
