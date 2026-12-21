#!/usr/bin/env python3
"""Real Linux multi-NIC / 802.1Q VLAN isolation test across two network namespaces.

Verifies end-to-end through real `someipxd` daemons that:
1. IPv4 SD and business multicast sharing the exact same group:port on VLAN 10 and VLAN 20
   never leak across domains.
2. IPv6 non-link-local SD and business multicast sharing the exact same group:port on VLAN 10
   and VLAN 20 never leak across domains (requires SO_BINDTODEVICE; IPV6_MULTICAST_ALL=0
   alone leaks on Linux).
3. Unicast UDP packets addressed to VLAN 10's IP but arriving on VLAN 20 (Linux weak-host
   spoofing) are blocked by SO_BINDTODEVICE, while legitimate VLAN 10 requests succeed.
"""
import os
import pathlib
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

from ipc import recv, send
from lifecycle_health import connect
from network_smoke import ROOT, request, wire


def run_cmd(cmd):
    subprocess.run(cmd, shell=True, check=True)


def wait_socket(path, proc):
    deadline = time.monotonic() + 5
    while not path.exists():
        assert proc.poll() is None, f"daemon exited early: {proc.returncode}"
        assert time.monotonic() < deadline, f"timed out waiting for {path}"
        time.sleep(0.01)


def wait_subscription_active(app, deadline_sec=5.0):
    deadline = time.monotonic() + deadline_sec
    app.settimeout(0.5)
    while True:
        assert time.monotonic() < deadline, "timed out waiting for subscription Active"
        try:
            msg = recv(app)
        except socket.timeout:
            continue
        ev = msg.get("Event", {}).get("Subscription")
        if ev and ev.get("state") == "Active":
            return


def collect_notifications(app, expected_count, grace_sec=0.35, total_timeout=5.0):
    items = []
    deadline = time.monotonic() + total_timeout
    app.settimeout(0.15)
    while len(items) < expected_count:
        assert time.monotonic() < deadline, f"received {len(items)}/{expected_count}: {items}"
        try:
            msg = recv(app)
        except socket.timeout:
            continue
        notif = msg.get("Event", {}).get("Notification")
        if notif is not None:
            items.append(bytes(notif["payload"]))
    # Wait a short grace window to catch any leaked cross-VLAN duplicates.
    grace_until = time.monotonic() + grace_sec
    while time.monotonic() < grace_until:
        app.settimeout(max(0.02, grace_until - time.monotonic()))
        try:
            msg = recv(app)
        except socket.timeout:
            break
        notif = msg.get("Event", {}).get("Notification")
        if notif is not None:
            items.append(bytes(notif["payload"]))
    return items


def domain_block(name, iface, addr, sd_target, sd_port):
    return f"""[[domains]]
name="{name}"
interface="{iface}"
address="{addr}"
[domains.discovery]
local_port={sd_port}
target="{sd_target}"
[domains.discovery.offer]
cyclic_offer_ms=100
"""


def provider_service_block(domain, udp_port, mc_endpoint):
    return f"""[[services]]
domain="{domain}"
service_id=4660
instance_id=1
major=1
udp_port={udp_port}
groups=[1]
multicast_groups=[{{group=1,endpoint="{mc_endpoint}"}}]
[[services.events]]
id=32769
transport="udp"
groups=[1]
"""


def consumer_remote_block(domain):
    return f"""[[remote_services]]
domain="{domain}"
service_id=4660
instance_id=1
major=1
groups=[1]
[[remote_services.events]]
id=32769
transport="udp"
groups=[1]
"""


def run_multicast_family(tmp, tx_pid, label, addrs, sd_target, sd_port, mc_endpoint, udp_port):
    """Run one IPv4 or IPv6 cross-VLAN SD + business multicast isolation check."""
    rx10, rx20, tx10, tx20 = addrs
    daemon_bin = str(ROOT / "target/debug/someipxd")

    consumer_cfg = (
        "schema_version=1\n"
        + domain_block("vlan10", "vlan10", rx10, sd_target, sd_port)
        + domain_block("vlan20", "vlan20", rx20, sd_target, sd_port)
        + consumer_remote_block("vlan10")
        + consumer_remote_block("vlan20")
    )
    prov10_cfg = (
        "schema_version=1\n"
        + domain_block("vlan10", "vlan10", tx10, sd_target, sd_port)
        + provider_service_block("vlan10", udp_port, mc_endpoint)
    )
    prov20_cfg = (
        "schema_version=1\n"
        + domain_block("vlan20", "vlan20", tx20, sd_target, sd_port)
        + provider_service_block("vlan20", udp_port, mc_endpoint)
    )

    procs, apps, logs = [], [], []
    try:
        def start_daemon(name, cfg_text, in_tx_ns=False):
            sock = tmp / f"{label}-{name}.sock"
            cfg = tmp / f"{label}-{name}.toml"
            cfg.write_text(cfg_text)
            log = open(tmp / f"{label}-{name}.log", "w+")
            logs.append(log)
            cmd = [daemon_bin, "--log-console", "--socket", str(sock), "--config", str(cfg)]
            if in_tx_ns:
                cmd = ["nsenter", "-t", str(tx_pid), "-n", *cmd]
            p = subprocess.Popen(cmd, stdout=log, stderr=log)
            procs.append(p)
            wait_socket(sock, p)
            return sock, p

        c_sock, c_proc = start_daemon("consumer", consumer_cfg, in_tx_ns=False)
        p10_sock, p10_proc = start_daemon("prov10", prov10_cfg, in_tx_ns=True)

        # Attach consumer and provider 10 first; verify SD Offer on vlan10 is NOT seen in vlan20.
        c10 = connect(str(c_sock), c_proc)
        c20 = connect(str(c_sock), c_proc)
        p10 = connect(str(p10_sock), p10_proc)
        apps.extend([c10, c20, p10])

        key10 = {"domain": "vlan10", "service_id": 4660, "instance_id": 1, "major": 1}
        key20 = {"domain": "vlan20", "service_id": 4660, "instance_id": 1, "major": 1}

        p10_s = request(p10, None, 1, {"Attach": {"name": "prov10", "config": prov10_cfg}})["Attached"]["session"]
        p10_ev = request(p10, p10_s, 2, {"RegisterEvent": {"service": key10, "event": 32769}})["Handle"]["handle"]
        request(p10, p10_s, 3, {"Provide": {"service": key10}})

        c10_s = request(c10, None, 1, {"Attach": {"name": "cons10", "config": consumer_cfg}})["Attached"]["session"]
        c20_s = request(c20, None, 1, {"Attach": {"name": "cons20", "config": consumer_cfg}})["Attached"]["session"]
        request(c10, c10_s, 2, {"Use": {"service": key10}})
        request(c20, c20_s, 2, {"Use": {"service": key20}})

        # Wait until vlan10 discovers prov10, then check vlan20 still has NOT discovered anything.
        deadline = time.monotonic() + 5
        seq = 10
        while True:
            seq += 1
            snap = request(c10, c10_s, seq, "Snapshot")["Snapshot"]["value"]
            svcs = snap["objects"]["services"]
            s10 = next((s for s in svcs if s["service"] == key10), None)
            s20 = next((s for s in svcs if s["service"] == key20), None)
            if s10 and s10["discovered"]:
                assert not (s20 and s20["discovered"]), (
                    f"{label} SD multicast leaked from vlan10 into vlan20: {svcs}"
                )
                break
            assert time.monotonic() < deadline, f"{label} vlan10 did not discover prov10: {svcs}"
            time.sleep(0.03)

        # Wait an extra SD cyclic interval (200ms) and re-check vlan20 still has no discovery.
        time.sleep(0.25)
        seq += 1
        snap = request(c10, c10_s, seq, "Snapshot")["Snapshot"]["value"]
        s20 = next((s for s in snap["objects"]["services"] if s["service"] == key20), None)
        assert not (s20 and s20["discovered"]), f"{label} delayed SD leak into vlan20: {s20}"

        # Now start provider 20 on vlan20 sharing the EXACT SAME SD & business multicast group:port.
        p20_sock, p20_proc = start_daemon("prov20", prov20_cfg, in_tx_ns=True)
        p20 = connect(str(p20_sock), p20_proc)
        apps.append(p20)
        p20_s = request(p20, None, 1, {"Attach": {"name": "prov20", "config": prov20_cfg}})["Attached"]["session"]
        p20_ev = request(p20, p20_s, 2, {"RegisterEvent": {"service": key20, "event": 32769}})["Handle"]["handle"]
        request(p20, p20_s, 3, {"Provide": {"service": key20}})

        # Subscribe both domains and wait until both subscriptions are Active.
        request(c10, c10_s, 3, {"Subscribe": {"service": key10, "events": [32769]}})
        request(c20, c20_s, 3, {"Subscribe": {"service": key20, "events": [32769]}})
        wait_subscription_active(c10)
        wait_subscription_active(c20)

        # Interleave 10 multicast publications from each VLAN provider on the shared group:port.
        expected10 = [f"{label}-vlan10-{i}".encode() for i in range(10)]
        expected20 = [f"{label}-vlan20-{i}".encode() for i in range(10)]
        for i in range(10):
            request(p10, p10_s, 20 + i, {"Publish": {"handle": p10_ev, "payload": list(expected10[i])}})
            request(p20, p20_s, 20 + i, {"Publish": {"handle": p20_ev, "payload": list(expected20[i])}})

        got10 = collect_notifications(c10, 10)
        got20 = collect_notifications(c20, 10)
        assert got10 == expected10, f"{label} vlan10 mismatch (leak or loss): got={got10}"
        assert got20 == expected20, f"{label} vlan20 mismatch (leak or loss): got={got20}"
        print(f"PASS {label} cross-VLAN SD + business multicast isolation ({mc_endpoint}): vlan10=10/10, vlan20=10/10, 0 leaks")
    finally:
        for a in apps:
            try:
                a.close()
            except Exception:
                pass
        for p in procs:
            p.send_signal(signal.SIGINT)
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for log in logs:
            log.close()


def run_unicast_cross_nic_isolation(tmp, tx_pid):
    """Verify Linux weak-host unicast spoofing across NICs/VLANs is blocked by SO_BINDTODEVICE."""
    daemon_bin = str(ROOT / "target/debug/someipxd")
    svc_port = 31222
    cfg_text = f"""schema_version=1
[[domains]]
name="vlan10"
interface="vlan10"
address="10.200.10.1"
[[services]]
domain="vlan10"
service_id=4660
instance_id=1
major=1
udp_port={svc_port}
[[services.methods]]
id=1
transport="udp"
"""
    sock = tmp / "unicast-rx.sock"
    cfg = tmp / "unicast-rx.toml"
    cfg.write_text(cfg_text)
    log = open(tmp / "unicast-rx.log", "w+")
    proc = subprocess.Popen(
        [daemon_bin, "--log-console", "--socket", str(sock), "--config", str(cfg)],
        stdout=log,
        stderr=log,
    )
    app = None
    try:
        wait_socket(sock, proc)
        app = connect(str(sock), proc)
        key = {"domain": "vlan10", "service_id": 4660, "instance_id": 1, "major": 1}
        sess = request(app, None, 1, {"Attach": {"name": "u-prov", "config": cfg_text}})["Attached"]["session"]
        request(app, sess, 2, {"RegisterMethod": {"service": key, "method": 1}})
        request(app, sess, 3, {"Provide": {"service": key}})

        # Send 5 spoofed requests from tx_ns routed over vlan20 targeting vlan10's IP (10.200.10.1).
        spoof_script = f"""
import socket, struct, subprocess
subprocess.run("ip route replace 10.200.10.1/32 dev vlan20 src 10.200.20.2", shell=True, check=True)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.20.2", 0))
for i in range(1, 6):
    pkt = struct.pack("!HHIHHBBBB", 0x1234, 1, 8 + 5, 0x41, i, 1, 1, 0, 0) + b"spoof"
    s.sendto(pkt, ("10.200.10.1", {svc_port}))
s.close()
subprocess.run("ip route del 10.200.10.1/32 dev vlan20", shell=True, check=True)
"""
        subprocess.run(["nsenter", "-t", str(tx_pid), "-n", "python3", "-c", spoof_script], check=True)

        # Ensure the vlan10 provider receives ZERO spoofed invocations.
        app.settimeout(0.35)
        try:
            unexpected = recv(app)
            raise AssertionError(f"weak-host cross-NIC packet leaked into vlan10 handler: {unexpected}")
        except socket.timeout:
            pass

        # Now send a legitimate request over vlan10 and confirm full round-trip reply.
        legit_proc = subprocess.Popen(
            [
                "nsenter", "-t", str(tx_pid), "-n", "python3", "-c",
                f"""
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.10.2", 0))
s.settimeout(3.0)
pkt = struct.pack("!HHIHHBBBB", 0x1234, 1, 8 + 5, 0x41, 99, 1, 1, 0, 0) + b"legit"
s.sendto(pkt, ("10.200.10.1", {svc_port}))
reply, addr = s.recvfrom(1024)
assert addr == ("10.200.10.1", {svc_port}), addr
assert reply[14] == 0x80 and reply[15] == 0 and reply[16:] == b"ok-v10", reply
s.close()
""",
            ]
        )
        app.settimeout(3.0)
        inv = recv(app)["Event"]["Invocation"]
        assert bytes(inv["payload"]) == b"legit", inv
        request(
            app, sess, 10,
            {"Reply": {"token": inv["token"], "message_type": 128, "return_code": 0, "payload": list(b"ok-v10")}},
        )
        assert legit_proc.wait(timeout=5) == 0
        print("PASS Linux cross-NIC weak-host unicast isolation: 5 spoofed vlan20->vlan10 packets blocked, legitimate vlan10 RR ok")
    finally:
        if app is not None:
            try:
                app.close()
            except Exception:
                pass
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()


def main():
    if os.uname().sysname != "Linux":
        print("SKIP Linux multi-NIC/VLAN isolation requires Linux network namespaces")
        return

    if os.environ.get("SX_VLAN_TEST_NS") != "1":
        env = os.environ.copy()
        env["SX_VLAN_TEST_NS"] = "1"
        result = subprocess.run(["unshare", "-Urn", sys.executable, __file__], env=env)
        sys.exit(result.returncode)

    tx_holder = subprocess.Popen(["unshare", "-n", "sleep", "600"])
    try:
        # Wait briefly for child netns to be distinct from current netns.
        my_ns = os.readlink("/proc/self/ns/net")
        deadline = time.monotonic() + 3
        while True:
            try:
                if os.readlink(f"/proc/{tx_holder.pid}/ns/net") != my_ns:
                    break
            except OSError:
                pass
            assert time.monotonic() < deadline, "child netns did not initialize"
            time.sleep(0.02)

        run_cmd(f"""
            ip link set lo up
            ip link add veth-a0 type veth peer name veth-a1
            ip link add veth-b0 type veth peer name veth-b1
            ip link set veth-a1 netns {tx_holder.pid}
            ip link set veth-b1 netns {tx_holder.pid}
            ip link set veth-a0 up
            ip link set veth-b0 up
            ip link add link veth-a0 name vlan10 type vlan id 10
            ip link add link veth-b0 name vlan20 type vlan id 20
            ip link set vlan10 up
            ip link set vlan20 up
            ip addr add 10.200.10.1/24 dev vlan10
            ip addr add 10.200.20.1/24 dev vlan20
            ip -6 addr add fd42:10::1/64 dev vlan10 nodad
            ip -6 addr add fd42:20::1/64 dev vlan20 nodad
        """)
        run_cmd(f"""
            nsenter -t {tx_holder.pid} -n sh -c '
                ip link set lo up
                ip link set veth-a1 up
                ip link set veth-b1 up
                ip link add link veth-a1 name vlan10 type vlan id 10
                ip link add link veth-b1 name vlan20 type vlan id 20
                ip link set vlan10 up
                ip link set vlan20 up
                ip addr add 10.200.10.2/24 dev vlan10
                ip addr add 10.200.20.2/24 dev vlan20
                ip -6 addr add fd42:10::2/64 dev vlan10 nodad
                ip -6 addr add fd42:20::2/64 dev vlan20 nodad
            '
        """)

        with tempfile.TemporaryDirectory(prefix="sx-vlan-iso-") as tmp_str:
            tmp = pathlib.Path(tmp_str)
            run_multicast_family(
                tmp, tx_holder.pid, "IPv4",
                ("10.200.10.1", "10.200.20.1", "10.200.10.2", "10.200.20.2"),
                "239.255.42.10:30490", 30490, "239.255.42.1:31000", 31010,
            )
            run_multicast_family(
                tmp, tx_holder.pid, "IPv6",
                ("fd42:10::1", "fd42:20::1", "fd42:10::2", "fd42:20::2"),
                "[ff14::42:10]:30491", 30491, "[ff14::42:1]:31001", 31011,
            )
            run_unicast_cross_nic_isolation(tmp, tx_holder.pid)
    finally:
        tx_holder.terminate()
        try:
            tx_holder.wait(timeout=3)
        except subprocess.TimeoutExpired:
            tx_holder.kill()
            tx_holder.wait()


if __name__ == "__main__":
    main()
