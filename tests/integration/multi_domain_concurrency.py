#!/usr/bin/env python3
"""Multi-domain 4-worker daemon concurrency test:
1. 4 domains hashed onto all 4 distinct workers/shards running concurrent RR & multi-subscriber events;
2. Single multi-domain application issuing cross-shard Call, Cancel, and clean session teardown;
3. Live `someipxctl domain pause/resume` on one shard with zero disturbance to active sibling shards;
4. Verification of real-time per-shard `diagnostics.runtime_lock.shards` and zero leaked resources/calls.
"""
import json
import os
import pathlib
import signal
import socket
import subprocess
import tempfile
import threading
import time

from ipc import recv, send
from network_smoke import ROOT


def fnv1a_worker(name: str, workers: int) -> int:
    h = 0xCBF29CE484222325
    for b in name.encode("utf-8"):
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h % workers


def distinct_domains(workers: int):
    chosen = [None] * workers
    for i in range(10000):
        cand = f"mdom_{i}"
        idx = fnv1a_worker(cand, workers)
        if chosen[idx] is None:
            chosen[idx] = cand
            if all(x is not None for x in chosen):
                return chosen
    raise RuntimeError("failed to find distinct domain names")


def pick_udp_ports(n: int):
    socks = []
    ports = []
    for _ in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        socks.append(s)
        ports.append(s.getsockname()[1])
    for s in socks:
        s.close()
    return ports


class AppPeer:
    def __init__(self, sock_path: str, name: str, config: str):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5.0)
        self.sock.connect(sock_path)
        self.session = None
        self.seq = 0
        self.lock = threading.Lock()
        self.results = {}
        self.events = []
        attached = self.ok({"Attach": {"name": name, "config": config}})
        self.session = attached["Attached"]["session"]

    def submit(self, command) -> int:
        with self.lock:
            self.seq += 1
            op = self.seq
            send(self.sock, {"id": op, "session": self.session, "command": command})
            return op

    def pump_once(self):
        msg = recv(self.sock)
        if "Result" in msg:
            r = msg["Result"]
            self.results[r["id"]] = r["result"]
        elif "Event" in msg:
            self.events.append(msg["Event"])

    def wait_result(self, op: int):
        while op not in self.results:
            self.pump_once()
        return self.results.pop(op)

    def ok(self, command):
        res = self.wait_result(self.submit(command))
        assert "Ok" in res, f"expected Ok for {command}, got {res}"
        return res["Ok"]

    def close(self):
        try:
            self.ok("Close")
        except Exception:
            pass
        self.sock.close()


def wait_daemon(sock_path: str, proc: subprocess.Popen):
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        assert proc.poll() is None, f"someipxd exited early: {proc.returncode}"
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(1.0)
        try:
            s.connect(sock_path)
            s.close()
            return
        except (FileNotFoundError, ConnectionRefusedError):
            s.close()
            time.sleep(0.02)
    raise AssertionError(f"daemon socket {sock_path} not ready")


def ctl_snapshot(ctl_bin: str, sock_path: str):
    out = subprocess.run(
        [ctl_bin, "--socket", sock_path, "status"],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(out.stdout)["Ok"]["Snapshot"]["value"]


def main():
    daemon_bin = str(ROOT / "target/debug/someipxd")
    ctl_bin = str(ROOT / "target/debug/someipxctl")
    iface = "lo0" if os.uname().sysname == "Darwin" else "lo"
    domains = distinct_domains(4)
    ports = pick_udp_ports(8)

    # Build deployment config with 4 domains (1 per shard) and 1 service per domain.
    cfg_lines = ["schema_version = 1"]
    services = []
    for idx, dom in enumerate(domains):
        sd_port = ports[idx]
        svc_port = ports[4 + idx]
        svc_id = 0x4500 + idx
        services.append({"domain": dom, "service_id": svc_id, "instance_id": 1, "major": 1})
        cfg_lines.append(
            f"""
[[domains]]
name = "{dom}"
interface = "{iface}"
address = "127.0.0.1"

[domains.discovery]
local_port = {sd_port}
target = "239.255.49.{10 + idx}:{sd_port}"

[[services]]
domain = "{dom}"
service_id = {svc_id}
instance_id = 1
major = 1
udp_port = {svc_port}
groups = [1]

[[services.methods]]
id = 1
transport = "udp"

[[services.events]]
id = 32769
transport = "udp"
groups = [1]
"""
        )
    full_cfg = "\n".join(cfg_lines)

    with tempfile.TemporaryDirectory(prefix="sx-multidom-") as temp:
        tmp = pathlib.Path(temp)
        cfg_path = tmp / "daemon.toml"
        cfg_path.write_text(full_cfg)
        sock_path = str(tmp / "someipxd.sock")
        log_file = open(tmp / "daemon.log", "w+")

        proc = subprocess.Popen(
            [
                daemon_bin,
                "--socket",
                sock_path,
                "--config",
                str(cfg_path),
                "--workers",
                "4",
            ],
            stdout=log_file,
            stderr=log_file,
        )
        try:
            wait_daemon(sock_path, proc)

            # Attach 4 providers (one per domain/shard) and 8 subscribers (two per domain so direct event bypass is suppressed).
            providers = []
            provider_Stops = []
            provider_threads = []
            subscribers = []

            for idx, svc_key in enumerate(services):
                dom_cfg = f'schema_version = 1\n[[services]]\ndomain = "{svc_key["domain"]}"\nservice_id = {svc_key["service_id"]}\ninstance_id = 1\nmajor = 1\nudp_port = {ports[4 + idx]}\ngroups = [1]\n[[services.methods]]\nid = 1\ntransport = "udp"\n[[services.events]]\nid = 32769\ntransport = "udp"\ngroups = [1]\n'
                prov = AppPeer(sock_path, f"prov-{idx}", dom_cfg)
                prov.ok({"RegisterMethod": {"service": svc_key, "method": 1}})
                ev_handle = prov.ok({"RegisterEvent": {"service": svc_key, "event": 32769}})["Handle"]["handle"]
                prov.ok({"Provide": {"service": svc_key}})
                providers.append((idx, svc_key, prov, ev_handle))

                dom_subs = []
                for sub_i in range(2):
                    sub = AppPeer(sock_path, f"sub-{idx}-{sub_i}", dom_cfg)
                    sub.ok({"Use": {"service": svc_key}})
                    sub.ok({"Subscribe": {"service": svc_key, "events": [32769]}})
                    dom_subs.append(sub)
                subscribers.append((idx, dom_subs))

            failures = []
            stop_providers = threading.Event()

            def run_provider(p: AppPeer):
                p.sock.settimeout(0.05)
                while not stop_providers.is_set():
                    try:
                        p.pump_once()
                    except socket.timeout:
                        pass
                    except (EOFError, OSError):
                        break
                    except Exception as exc:
                        failures.append(f"provider pump: {exc!r}")
                        break
                    while p.events:
                        ev = p.events.pop(0)
                        inv = ev.get("Invocation")
                        if inv and not inv["fire_and_forget"]:
                            # Artificial tiny hold on method payload == [0xFE] for Cancel test
                            if inv["payload"] == [0xFE]:
                                time.sleep(0.08)
                            p.submit(
                                {
                                    "Reply": {
                                        "token": inv["token"],
                                        "message_type": 0x80,
                                        "return_code": 0,
                                        "payload": inv["payload"],
                                        "confirm": False,
                                    }
                                }
                            )

            for _idx, _svc_key, prov, _ev_handle in providers:
                t = threading.Thread(target=run_provider, args=(prov,), daemon=True)
                t.start()
                provider_threads.append(t)

            # 1) 8 concurrent callers across 4 shards + live PauseDomain/ResumeDomain on shard 0 while shards 1..3 run!
            barrier = threading.Barrier(9)

            def caller_worker(cid: int, shard_idx: int):
                try:
                    svc_key = services[shard_idx]
                    dom_cfg = f'schema_version = 1\n[[services]]\ndomain = "{svc_key["domain"]}"\nservice_id = {svc_key["service_id"]}\ninstance_id = 1\nmajor = 1\nudp_port = {ports[4 + shard_idx]}\ngroups = [1]\n[[services.methods]]\nid = 1\ntransport = "udp"\n[[services.events]]\nid = 32769\ntransport = "udp"\ngroups = [1]\n'
                    client = AppPeer(sock_path, f"caller-{cid}", dom_cfg)
                    client.ok({"Use": {"service": svc_key}})
                    barrier.wait()
                    for i in range(60):
                        payload = [(cid + i) & 0x7F] * 24
                        res = client.wait_result(
                            client.submit(
                                {
                                    "Call": {
                                        "service": svc_key,
                                        "method": 1,
                                        "payload": payload,
                                        "timeout_ms": 2000,
                                        "fire_and_forget": False,
                                    }
                                }
                            )
                        )
                        if shard_idx != 0:
                            assert "Ok" in res, f"sibling shard {shard_idx} failed during shard 0 pause: {res}"
                            assert res["Ok"]["Response"]["payload"] == payload
                    client.close()
                except Exception as exc:
                    failures.append(f"caller {cid} (shard {shard_idx}): {exc!r}")

            def admin_pause_flap():
                try:
                    barrier.wait()
                    subprocess.run(
                        [ctl_bin, "--socket", sock_path, "domain", "pause", domains[0]],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    time.sleep(0.05)
                    subprocess.run(
                        [ctl_bin, "--socket", sock_path, "domain", "resume", domains[0]],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                except Exception as exc:
                    failures.append(f"admin pause/resume: {exc!r}")

            workers = [
                threading.Thread(target=caller_worker, args=(cid, cid % 4))
                for cid in range(8)
            ]
            workers.append(threading.Thread(target=admin_pause_flap))
            for w in workers:
                w.start()
            for w in workers:
                w.join(timeout=15.0)
                assert not w.is_alive(), "concurrent caller/admin thread hung"
            assert not failures, failures

            # 2) Single multi-domain application operating across all 4 domains: Call, Cancel, and abrupt disconnect!
            multi_cfg_lines = ["schema_version = 1"]
            for idx, svc_key in enumerate(services):
                multi_cfg_lines.append(
                    f'[[services]]\ndomain = "{svc_key["domain"]}"\nservice_id = {svc_key["service_id"]}\ninstance_id = 1\nmajor = 1\nudp_port = {ports[4 + idx]}\ngroups = [1]\n[[services.methods]]\nid = 1\ntransport = "udp"\n[[services.events]]\nid = 32769\ntransport = "udp"\ngroups = [1]\n'
                )
            multi = AppPeer(sock_path, "multi-domain-client", "\n".join(multi_cfg_lines))
            for svc_key in services:
                multi.ok({"Use": {"service": svc_key}})
            in_flight = []
            for svc_key in services:
                op = multi.submit(
                    {
                        "Call": {
                            "service": svc_key,
                            "method": 1,
                            "payload": [0xFE],
                            "timeout_ms": 2000,
                            "fire_and_forget": False,
                        }
                    }
                )
                in_flight.append(op)
                multi.submit({"Cancel": {"operation": op, "deadline_elapsed": False}})
            for op in in_flight:
                res = multi.wait_result(op)
                if "Err" in res:
                    assert res["Err"]["code"] == "Cancelled", res
                else:
                    assert res["Ok"]["Response"]["payload"] == [0xFE], res
            multi.sock.close()  # Abrupt disconnect exercises multi-shard Dekker cleanup

            # 3) Publish 25 events on each of the 4 shards and verify all 8 subscribers receive every sample.
            for idx, _svc_key, prov, ev_handle in providers:
                for seq in range(25):
                    prov.submit(
                        {
                            "Publish": {
                                "handle": ev_handle,
                                "payload": [idx, seq],
                            }
                        }
                    )

            for idx, dom_subs in subscribers:
                for sub in dom_subs:
                    received = []
                    deadline = time.monotonic() + 5.0
                    while len(received) < 25 and time.monotonic() < deadline:
                        while sub.events:
                            ev = sub.events.pop(0)
                            if "Notification" in ev:
                                received.append(ev["Notification"]["payload"])
                        if len(received) < 25:
                            sub.pump_once()
                    assert received == [[idx, s] for s in range(25)], (idx, len(received))
                    sub.close()

            # 4) Inspect real-time per-shard lock telemetry via someipxctl status --json.
            status = ctl_snapshot(ctl_bin, sock_path)
            shards = status["diagnostics"]["runtime_lock"]["shards"]
            assert len(shards) == 4, shards
            assert status["diagnostics"]["runtime_lock"]["consistency"] == "per_shard"
            assert sum(s["execution"]["inline"] for s in shards) > 0, shards
            assert sum(s["execution"]["ipc_received"] for s in shards) > 0, shards
            for s_idx, entry in enumerate(shards):
                assert entry["shard"] == s_idx
                assert entry["lock_calls"] > 0, f"shard {s_idx} saw 0 lock calls: {shards}"

            stop_providers.set()
            for t in provider_threads:
                t.join(timeout=3.0)
            for _idx, _svc_key, prov, _ev_handle in providers:
                prov.close()

            # Wait briefly for session disconnects to settle and verify zero leaked state.
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                final_status = ctl_snapshot(ctl_bin, sock_path)
                if final_status["applications"] == 0:
                    break
                time.sleep(0.03)
            assert final_status["applications"] == 0, final_status
            assert final_status["resources"] == 0, final_status
            assert final_status["pending_calls"] == 0, final_status
            assert not failures, failures
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            log_file.close()


if __name__ == "__main__":
    main()
