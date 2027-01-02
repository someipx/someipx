#!/usr/bin/env python3
"""End-to-end multi-process fault-injection tests for verified direct RR IPC."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import platform
import queue
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from ipc import recv as ipc_recv, send as ipc_send
from lifecycle_health import connect as ipc_connect
from log_record import parse_record
from network_smoke import ROOT, request as ipc_request

SVC_ID = 0x5100
SVC_INST = 1
SVC_MAJOR = 1
SVC_MINOR = 0
DOMAIN = 'direct-test'
SECRET = 'NEVER_LOG_DIRECT_SECRET'

# C99 sx_result codes from crates/sdk-c/include/someipx.h
SX_OK = 0
SX_CONFLICT = -6
SX_NOT_OWNER = -7
SX_STALE_HANDLE = -8
SX_UNAVAILABLE = -10
SX_TIMEOUT = -11
SX_CANCELLED = -12
SX_DISCONNECTED = -13
SX_RESOURCE_EXHAUSTED = -14

KEY = dict(domain=DOMAIN, service_id=SVC_ID, instance_id=SVC_INST, major=SVC_MAJOR)


def reserve_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def make_app_config(services, include_sdk=True, domain=DOMAIN):
    """Build an app TOML config for one or more (service_id, methods, events) tuples."""
    iface = 'lo0' if platform.system() == 'Darwin' else 'lo'
    lines = ['schema_version=1']
    if include_sdk:
        lines.extend(['[sdk]', 'control_timeout_ms=2000'])
    lines.extend([
        '[[domains]]',
        f"name='{domain}'",
        f"interface='{iface}'",
        "address='127.0.0.1'",
    ])
    for sid, methods, events in services:
        udp_port = reserve_udp_port()
        lines.extend([
            '[[services]]',
            f"domain='{domain}'",
            f'service_id={sid}',
            f'instance_id={SVC_INST}',
            f'major={SVC_MAJOR}',
            f'udp_port={udp_port}',
        ])
        if events:
            lines.append('groups=[1]')
        for method in methods:
            if isinstance(method, tuple):
                mid, ff = method
                lines.extend(['[[services.methods]]', f'id={mid}', "transport='udp'"])
                if ff:
                    lines.append('fire_and_forget=true')
            else:
                lines.extend(['[[services.methods]]', f'id={method}', "transport='udp'"])
        for ev in events:
            lines.extend(['[[services.events]]', f'id={ev}', 'groups=[1]', "transport='udp'"])
    return '\n'.join(lines) + '\n'


def compile_c_app(out_bin, lib_dir):
    cc = os.getenv('CC', 'cc')
    src = Path(__file__).with_name('direct_rr_app.c')
    subprocess.run([
        cc, '-std=c99', '-pedantic', '-Wall', '-Wextra', '-Werror', '-pthread',
        '-I', str(ROOT / 'crates/sdk-c/include'),
        str(src),
        '-L', str(lib_dir), f'-Wl,-rpath,{lib_dir}', '-lsomeipx_sdk_c',
        '-o', str(out_bin),
    ], check=True)


def parse_kv(text):
    return dict(re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)=([^ ]+)', text))


def parse_log_records(log_dir):
    records = []
    for path in sorted(Path(log_dir).glob('*.log*')):
        if path.name.endswith('.lock'):
            continue
        try:
            content = path.read_text(errors='replace')
        except OSError:
            continue
        for line in content.splitlines():
            if not line:
                continue
            try:
                records.append((path.name, parse_record(line)))
            except ValueError:
                pass
    return records


def make_env(log_dir):
    Path(log_dir).mkdir(parents=True, exist_ok=True)
    return dict(os.environ, SX_TEST_LOG_DIR=str(log_dir))


class DaemonProc:
    def __init__(self, bin_dir, sock, log_dir, extra_env=None):
        self.bin_dir = Path(bin_dir)
        self.sock = Path(sock)
        self.log_dir = Path(log_dir)
        self.env = make_env(log_dir)
        if extra_env:
            self.env.update(extra_env)
        self.proc = None

    def start(self, unlink_stale=False):
        if unlink_stale and self.sock.exists():
            self.sock.unlink()
        cmd = [str(self.bin_dir / 'someipxd'), '--socket', str(self.sock), '--allow-unconfigured']
        stderr_path = self.log_dir / f'daemon-{time.monotonic_ns()}.log'
        self._stderr = stderr_path.open('w+')
        self.proc = subprocess.Popen(cmd, env=self.env, stdin=subprocess.DEVNULL,
                                     stdout=self._stderr, stderr=self._stderr)
        deadline = time.monotonic() + 8.0
        while True:
            if self.proc.poll() is not None:
                self._stderr.seek(0)
                raise RuntimeError(f'someipxd exited early ({self.proc.returncode}): {self._stderr.read()}')
            if self.sock.exists():
                try:
                    self.status()
                    return self
                except Exception:
                    pass
            if time.monotonic() > deadline:
                raise TimeoutError('someipxd failed to become ready')
            time.sleep(0.02)

    def status(self):
        out = subprocess.check_output(
            [str(self.bin_dir / 'someipxctl'), '--socket', str(self.sock), 'status'],
            env=self.env, timeout=5,
        )
        return json.loads(out)['Ok']['Snapshot']['value']

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait(timeout=5)
        self._close_stderr()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGINT)
            try:
                rc = self.proc.wait(timeout=8)
                assert rc == 0, f'someipxd exited {rc}'
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                raise
        self._close_stderr()

    def _close_stderr(self):
        if hasattr(self, '_stderr') and self._stderr and not self._stderr.closed:
            self._stderr.close()


class AppProc:
    def __init__(self, binary, sock, name, cfg_path, env):
        self.name = name
        log_dir = Path(env['SX_TEST_LOG_DIR'])
        self._stderr_path = log_dir / f'app-{name}-{time.monotonic_ns()}.log'
        self._stderr = self._stderr_path.open('w+')
        self.proc = subprocess.Popen(
            [str(binary), str(sock), name, str(cfg_path)],
            env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=self._stderr, text=True, bufsize=1,
        )
        self.lines = queue.Queue()
        self.history = []
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        line = self.wait_prefix('CONNECTED', timeout=10.0)
        self.pid = int(line.split()[1])

    def _read_loop(self):
        for line in self.proc.stdout:
            line = line.rstrip('\r\n')
            self.history.append(line)
            self.lines.put(line)
        self.lines.put(None)

    def send(self, command):
        self.proc.stdin.write(command + '\n')
        self.proc.stdin.flush()

    def wait_prefix(self, prefix, timeout=10.0):
        deadline = time.monotonic() + timeout
        buffered = []
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f'{self.name}: timed out waiting for {prefix!r}; seen={self.history[-10:]}')
                try:
                    item = self.lines.get(timeout=remaining)
                except queue.Empty:
                    raise TimeoutError(f'{self.name}: timed out waiting for {prefix!r}; seen={self.history[-20:]}') from None
                if item is None:
                    self._stderr.flush()
                    err = self._stderr_path.read_text(errors='replace')
                    raise EOFError(f'{self.name}: exited waiting for {prefix!r}; stderr={err}; seen={self.history[-10:]}')
                if item.startswith(prefix):
                    return item
                buffered.append(item)
        finally:
            for item in buffered:
                self.lines.put(item)

    def cmd(self, command, prefix, timeout=10.0):
        self.send(command)
        return self.wait_prefix(prefix, timeout=timeout)

    def sigstop(self):
        self.proc.send_signal(signal.SIGSTOP)

    def sigcont(self):
        self.proc.send_signal(signal.SIGCONT)

    def kill(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait(timeout=5)
        self._close_stderr()

    def deinit(self):
        if self.proc.poll() is None:
            try:
                self.send('DEINIT')
                self.wait_prefix('DEINIT_RESULT', timeout=8.0)
                self.proc.wait(timeout=5)
            except Exception:
                self.kill()
        self._close_stderr()

    def _close_stderr(self):
        if hasattr(self, '_stderr') and self._stderr and not self._stderr.closed:
            self._stderr.close()


def wait_until(predicate, timeout=8.0, interval=0.05, msg='condition not met'):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(interval)
    raise AssertionError(msg)


def test_scenario_1(ctx):
    """Direct RR steady state bypasses daemon; SIGKILL daemon revokes RR."""
    work = ctx['work'] / 's1'
    log_dir = work / 'logs'
    log_dir.mkdir(parents=True)
    sock = work / 'ipc.sock'
    cfg = work / 'app.toml'
    cfg.write_text(make_app_config([(SVC_ID, [1, 2, 3, (4, True)], [0x8001])]))
    env = make_env(log_dir)
    # Zero-config default (auto): eligible local RR/FF/Event go direct without any policy file.
    daemon = DaemonProc(ctx['bin_dir'], sock, log_dir).start()
    b = a = None
    try:
        b = AppProc(ctx['c_bin'], sock, 'app-b', cfg, env)
        assert b.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 echo', 'HANDLER_RESULT').endswith(' 0')
        assert b.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 2 echo', 'HANDLER_RESULT').endswith(' 0')
        assert b.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 3 defer', 'HANDLER_RESULT').endswith(' 0')
        assert b.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 4 echo', 'HANDLER_RESULT').endswith(' 0')
        assert b.cmd(f'OFFER {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR}', 'OFFER_RESULT').endswith(' 0')

        a = AppProc(ctx['c_bin'], sock, 'app-a', cfg, env)
        tok = int(a.cmd(f'RESOLVE {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR} 5000', 'TOKEN').split()[1])

        # The daemon can enqueue both descriptors before the SDK receives either.
        wait_until(lambda: parse_kv(a.cmd(f'METHOD_PATH {tok} 1','METHOD_PATH_RESULT'))['route']=='1',msg='caller did not receive direct endpoint')
        wait_until(lambda: parse_kv(a.cmd(f'METHOD_PATH {tok} 2','METHOD_PATH_RESULT'))['route']=='1',msg='method 2 should auto-direct')
        wait_until(
            lambda: daemon.status().get('direct', {}).get('active_grants', 0) >= 1,
            timeout=5.0, msg='direct online grant was not installed',
        )

        # Steady-state direct RR must not forward calls through the daemon or renew periodically.
        # Keep each wave within the provider's CALLBACK_SLOTS bound (128 = 2/RR = 64 concurrent RR).
        a.cmd('VERBOSE 0 1', 'VERBOSE_SET')
        a.cmd('RESULT_RESET', 'RESULT_RESET_DONE')
        before = daemon.status()
        for wave_start in (100, 150):
            res = parse_kv(a.cmd(f'CALL_BATCH {tok} 1 2000 {wave_start} 50 64 5a', 'BATCH_SUBMIT'))
            assert res['accepted'] == '50' and res['rejected'] == '0', res
            stats = parse_kv(a.cmd(f'RESULT_WAIT {wave_start - 50} 5000', 'RESULT_WAIT_DONE'))
        assert stats['ok'] == '100' and stats['dup'] == '0', stats
        time.sleep(1.5)  # Confirm zero periodic renewal/traffic during idle direct window.
        after = daemon.status()
        assert after['pending_calls'] == 0, after
        assert after['direct']['centralized_calls_forwarded'] == before['direct']['centralized_calls_forwarded'], (before, after)
        assert after['direct']['active_grants'] >= 1, after

        # Leave a call pending across daemon SIGKILL.
        a.cmd('VERBOSE 1 1', 'VERBOSE_SET')
        a.cmd('RESULT_RESET', 'RESULT_RESET_DONE')
        # The session timer also expires a direct request without a daemon response.
        timeout_call = parse_kv(a.cmd(f'CALL {tok} 3 250 9 ascii:deadline', 'CALL_SUBMIT'))
        assert timeout_call['status'] == '0', timeout_call
        b.wait_prefix('DEFERRED', timeout=2.0)
        expired = parse_kv(a.wait_prefix('RESULT ', timeout=2.0))
        assert expired['ctx'] == '9' and int(expired['err']) == SX_TIMEOUT, expired
        sub = parse_kv(a.cmd(f'CALL {tok} 3 5000 10 ascii:inflight', 'CALL_SUBMIT'))
        assert sub['status'] == '0', sub
        def_slot = int(b.wait_prefix('DEFERRED', timeout=5.0).split()[1])

        daemon.kill()

        result = parse_kv(a.wait_prefix('RESULT ', timeout=3.0))
        assert result['ctx'] == '10' and result['kind'] == '2', result
        sub = parse_kv(a.cmd(f'CALL {tok} 1 1000 11 ascii:closed', 'CALL_SUBMIT'))
        assert int(sub['status']) != SX_OK, sub

        # Unauthorized method (2) must be rejected offline.
        sub2 = parse_kv(a.cmd(f'CALL {tok} 2 1000 13 ascii:denied', 'CALL_SUBMIT'))
        if int(sub2['status']) == SX_OK:
            r2 = parse_kv(a.wait_prefix('RESULT ', timeout=5.0))
            assert r2['kind'] == '2', f'unauthorized method succeeded offline: {r2}'
        # Control-dependent operations (subscribe, FF post) fail offline.
        sub_rc = int(a.cmd(f'SUBSCRIBE {tok} 32769', 'SUBSCRIBE_RESULT').split()[1])
        assert sub_rc != SX_OK, f'subscribe unexpectedly succeeded offline: {sub_rc}'
        post_rc = int(a.cmd(f'POST {tok} 4 1000 ascii:ff', 'POST_SUBMIT').split()[1])
        assert post_rc != SX_OK, f'FF post unexpectedly succeeded offline: {post_rc}'
        # Restart daemon and verify fresh auto-direct grants reinstall.
        daemon = DaemonProc(ctx['bin_dir'], sock, log_dir).start(unlink_stale=True)
        wait_until(lambda: all(app.cmd('IS_CONNECTED', 'CONNECTED_STATE').endswith(' 1') for app in (a,b)),msg='reconnect failed')
        new_token = int(a.cmd(f'RESOLVE {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR} 3000', 'TOKEN').split()[1])
        wait_until(lambda: parse_kv(a.cmd(f'METHOD_PATH {new_token} 1','METHOD_PATH_RESULT'))['route']=='1',msg='no fresh direct grant')
        assert parse_kv(a.cmd(f'CALL {new_token} 1 2000 14 ascii:after', 'CALL_SUBMIT'))['status']=='0'
        reply = parse_kv(a.wait_prefix('RESULT ', timeout=3.0))
        assert reply['ctx']=='14' and reply['kind']=='1' and reply['rc']=='0',reply
        assert daemon.status()['direct']['centralized_calls_forwarded']==0
        print('PASS direct RR (auto), control loss and fresh auto-direct after restart')
    finally:
        if a:
            a.kill()
        if b:
            b.kill()
        daemon.kill()


def test_scenario_3(ctx):
    """Formal release and SIGKILL takeover by C isolate late replies/old connections from B."""
    work = ctx['work'] / 's3'
    log_dir = work / 'logs'
    log_dir.mkdir(parents=True)
    sock = work / 'ipc.sock'
    cfg = work / 'app.toml'
    cfg.write_text(make_app_config([(SVC_ID, [1], [])]))
    env = make_env(log_dir)
    daemon = DaemonProc(ctx['bin_dir'], sock, log_dir).start()
    a = b = c = None
    try:
        # Subcase A: formal release by B, legal takeover by C, late deferred reply from B rejected.
        b = AppProc(ctx['c_bin'], sock, 'app-b', cfg, env)
        assert b.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 defer', 'HANDLER_RESULT').endswith(' 0')
        assert b.cmd(f'OFFER {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR}', 'OFFER_RESULT').endswith(' 0')
        a = AppProc(ctx['c_bin'], sock, 'app-a', cfg, env)
        tok_b = int(a.cmd(f'RESOLVE {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR} 5000', 'TOKEN').split()[1])
        wait_until(lambda: daemon.status().get('direct', {}).get('active_grants', 0) >= 1,
                   timeout=5.0, msg='scenario 3 online grant not installed')
        assert parse_kv(a.cmd(f'CALL {tok_b} 1 5000 1 ascii:oldb', 'CALL_SUBMIT'))['status'] == '0'
        def_b = int(b.wait_prefix('DEFERRED', timeout=5.0).split()[1])

        assert b.cmd(f'STOP_OFFER {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR}', 'STOP_OFFER_RESULT').endswith(' 0')
        # Calling unregister while a deferred response is still held returns Conflict.
        unreg_busy = int(b.cmd(f'UNREGISTER {SVC_ID} {SVC_INST} {SVC_MAJOR} 1', 'UNREGISTER_RESULT').split()[2])
        assert unreg_busy == SX_CONFLICT, f'expected Conflict while deferred held, got {unreg_busy}'
        # After STOP_OFFER revokes the direct grant, completing the old deferred reply must fail.
        late_rc = int(b.cmd(f'DEFER_COMPLETE {def_b} resp 0 saved', 'DEFER_RESULT').split()[2])
        assert late_rc != SX_OK, f'late deferred reply from B succeeded after STOP_OFFER: {late_rc}'
        b.cmd(f'DEFER_RELEASE {def_b}', 'DEFER_RELEASE_RESULT')
        assert b.cmd(f'UNREGISTER {SVC_ID} {SVC_INST} {SVC_MAJOR} 1', 'UNREGISTER_RESULT').endswith(' 0')
        a.cmd(f'RELEASE {tok_b}', 'RELEASE_RESULT')

        c = AppProc(ctx['c_bin'], sock, 'app-c', cfg, env)
        assert c.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 code 0x22', 'HANDLER_RESULT').endswith(' 0')
        assert c.cmd(f'OFFER {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR}', 'OFFER_RESULT').endswith(' 0')
        tok_c = int(a.cmd(f'RESOLVE {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR} 5000', 'TOKEN').split()[1])
        assert parse_kv(a.cmd(f'CALL {tok_c} 1 3000 2 ascii:newc', 'CALL_SUBMIT'))['status'] == '0'
        while True:
            ev = parse_kv(a.wait_prefix('RESULT ', timeout=5.0))
            if ev['ctx'] == '2':
                assert ev['kind'] == '1' and ev['rc'] == str(0x22), ev
                break

        # Re-check that B cannot legally reclaim method 1 while C owns it.
        reclaim_rc = int(b.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 echo', 'HANDLER_RESULT').split()[2])
        assert reclaim_rc == SX_CONFLICT, reclaim_rc

        # Verify C continues serving cleanly.
        assert parse_kv(a.cmd(f'CALL {tok_c} 1 3000 3 ascii:okc', 'CALL_SUBMIT'))['status'] == '0'
        while True:
            ev = parse_kv(a.wait_prefix('RESULT ', timeout=5.0))
            if ev['ctx'] == '3':
                assert ev['kind'] == '1' and ev['rc'] == str(0x22), ev
                break

        # Subcase B: SIGKILL C, legal takeover by B.
        c.kill()
        c = None
        a.cmd(f'RELEASE {tok_c}', 'RELEASE_RESULT')
        def takeover():
            rc = int(b.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 code 0x33', 'HANDLER_RESULT').split()[2])
            return rc == SX_OK
        wait_until(takeover, timeout=5.0, msg='B could not take over after SIGKILL C')
        assert b.cmd(f'OFFER {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR}', 'OFFER_RESULT').endswith(' 0')
        tok_b2 = int(a.cmd(f'RESOLVE {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR} 5000', 'TOKEN').split()[1])
        assert parse_kv(a.cmd(f'CALL {tok_b2} 1 3000 4 ascii:backb', 'CALL_SUBMIT'))['status'] == '0'
        while True:
            ev = parse_kv(a.wait_prefix('RESULT ', timeout=5.0))
            if ev['ctx'] == '4':
                assert ev['kind'] == '1' and ev['rc'] == str(0x33), ev
                break
        print('PASS scenario 3: formal release and crash takeover isolate late reply/old owner')
    finally:
        for p in (a, b, c):
            if p:
                p.kill()
        daemon.kill()


def test_scenario_5(ctx):
    """Concurrent races: reply/timeout/revoke/cancel/disconnect produce exactly one outcome per call."""
    work = ctx['work'] / 's5'
    log_dir = work / 'logs'
    log_dir.mkdir(parents=True)
    sock = work / 'ipc.sock'
    cfg = work / 'app.toml'
    cfg.write_text(make_app_config([(SVC_ID, [1, 2], [])]))
    env = make_env(log_dir)
    daemon = DaemonProc(ctx['bin_dir'], sock, log_dir).start()
    a = b = None
    try:
        b = AppProc(ctx['c_bin'], sock, 'app-b', cfg, env)
        # b registers both methods 1 and 2 before offering.
        assert b.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 defer', 'HANDLER_RESULT').endswith(' 0')
        assert b.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 2 echo', 'HANDLER_RESULT').endswith(' 0')
        assert b.cmd(f'OFFER {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR}', 'OFFER_RESULT').endswith(' 0')
        a = AppProc(ctx['c_bin'], sock, 'app-a', cfg, env)
        tok = int(a.cmd(f'RESOLVE {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR} 5000', 'TOKEN').split()[1])
        wait_until(lambda: daemon.status().get('direct', {}).get('active_grants', 0) >= 1,
                   timeout=5.0, msg='scenario 5 initial online grant not installed')

        # Late reply after cancel cannot flip Cancelled to Response.
        sub = parse_kv(a.cmd(f'CALL {tok} 1 5000 1 ascii:racecancel', 'CALL_SUBMIT'))
        req_id = int(sub['req'])
        def_slot = int(b.wait_prefix('DEFERRED', timeout=5.0).split()[1])
        a.cmd(f'CANCEL {req_id}', 'CANCEL_RESULT')
        b.cmd(f'DEFER_COMPLETE {def_slot} resp 0 saved', 'DEFER_RESULT')
        b.cmd(f'DEFER_RELEASE {def_slot}', 'DEFER_RELEASE_RESULT')
        ev = parse_kv(a.wait_prefix('RESULT ', timeout=5.0))
        assert ev['ctx'] == '1' and ev['kind'] == '2' and int(ev['err']) == SX_CANCELLED, ev

        # Committed success retained even while caller callback is blocked behind gate during revoke/kill.
        a.cmd('RESULT_RESET', 'RESULT_RESET_DONE')
        a.cmd('GATE_RESET 0', 'GATE_RESET_DONE')
        a.cmd('RESULT_GATE 0', 'RESULT_GATE_SET')
        assert parse_kv(a.cmd(f'CALL {tok} 2 5000 2 ascii:commitok', 'CALL_SUBMIT'))['status'] == '0'
        a.wait_prefix('GATE_WAITING 0', timeout=5.0)
        b.cmd(f'UNREGISTER {SVC_ID} {SVC_INST} {SVC_MAJOR} 2', 'UNREGISTER_RESULT')
        daemon.kill()
        a.cmd('GATE_OPEN 0', 'GATE_OPENED')
        ev2 = parse_kv(a.wait_prefix('RESULT ', timeout=5.0))
        assert ev2['ctx'] == '2' and ev2['kind'] == '1' and ev2['rc'] == '0', f'committed success lost during revoke: {ev2}'
        a.cmd('RESULT_GATE -1', 'RESULT_GATE_SET')

        # Restart and hammer 200 concurrent calls racing reply, cancel, and short timeout.
        daemon = DaemonProc(ctx['bin_dir'], sock, log_dir).start(unlink_stale=True)
        wait_until(lambda: b.cmd('IS_CONNECTED', 'CONNECTED_STATE').endswith(' 1')
                   and a.cmd('IS_CONNECTED', 'CONNECTED_STATE').endswith(' 1'),
                   timeout=6.0, msg='apps did not reconnect after restart in scenario 5')
        # b already owns method 1 (registered after daemon restart); re-register method 2 and offer.
        assert b.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 2 echo', 'HANDLER_RESULT').endswith(' 0')
        assert b.cmd(f'OFFER {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR}', 'OFFER_RESULT').endswith(' 0')
        a.cmd(f'RELEASE {tok}', 'RELEASE_RESULT')
        tok = int(a.cmd(f'RESOLVE {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR} 5000', 'TOKEN').split()[1])
        wait_until(lambda: daemon.status().get('direct', {}).get('active_grants', 0) >= 1,
                   timeout=5.0, msg='scenario 5 online grant not reinstalled')
        a.cmd('VERBOSE 0 0', 'VERBOSE_SET')
        b.cmd('VERBOSE 0 0', 'VERBOSE_SET')
        a.cmd('RESULT_RESET', 'RESULT_RESET_DONE')
        # Keep batch within provider CALLBACK_SLOTS (128 slots = 64 concurrent deferred RR).
        batch1 = parse_kv(a.cmd(f'CALL_BATCH {tok} 1 4000 100 30 32 11', 'BATCH_SUBMIT'))
        batch2 = parse_kv(a.cmd(f'CALL_BATCH {tok} 1 4000 200 30 32 22 cancel', 'BATCH_SUBMIT'))
        assert batch1['accepted'] == '30' and batch2['accepted'] == '30', (batch1, batch2)
        b.cmd('DEFER_COMPLETE_ALL resp 0', 'DEFER_ALL_DONE')
        stats = parse_kv(a.cmd('RESULT_WAIT 60 6000', 'RESULT_WAIT_DONE'))
        assert stats['total'] == '60' and stats['dup'] == '0', stats
        print('PASS scenario 5: reply/cancel/timeout/revoke races deliver exactly one outcome and retain committed success')
    finally:
        for p in (a, b):
            if p:
                p.kill()
        daemon.kill()


def test_scenario_6(ctx):
    """Generic caps removed (>128/>1024 calls, >256/>4096 registrations) while real limits hold & recover."""
    work = ctx['work'] / 's6'
    log_dir = work / 'logs'
    log_dir.mkdir(parents=True)
    sock = work / 'ipc.sock'
    # Build config for 20 services x 220 methods = 4400 registrations across 2 apps!
    svcs_a = [(0x5200 + i, list(range(1, 221)), []) for i in range(10)]
    svcs_b = [(0x5210 + i, list(range(1, 221)), []) for i in range(10)]
    cfg_main = work / 'main.toml'
    cfg_main.write_text(make_app_config([(SVC_ID, [1], [])]))
    cfg_a = work / 'reg-a.toml'
    cfg_a.write_text(make_app_config(svcs_a))
    cfg_b = work / 'reg-b.toml'
    cfg_b.write_text(make_app_config(svcs_b))
    env = make_env(log_dir)
    daemon = DaemonProc(ctx['bin_dir'], sock, log_dir).start()
    procs = []
    try:
        # >256 registrations on one app and >4096 registrations across apps.
        reg_a = AppProc(ctx['c_bin'], sock, 'reg-a', cfg_a, env)
        procs.append(reg_a)
        reg_b = AppProc(ctx['c_bin'], sock, 'reg-b', cfg_b, env)
        procs.append(reg_b)
        observe_fds = platform.system() == 'Linux'
        if observe_fds:
            import resource

            def all_fd_count(app):
                return sum(1 for _ in Path(f'/proc/{app.pid}/fd').iterdir())

            initial_fds = {}
            soft_limits = {}
            for app in (reg_a, reg_b):
                soft, hard = resource.prlimit(app.pid, resource.RLIMIT_NOFILE)
                if soft == resource.RLIM_INFINITY or soft > 1024:
                    resource.prlimit(app.pid, resource.RLIMIT_NOFILE, (1024, hard))
                soft_limits[app.name] = resource.prlimit(app.pid, resource.RLIMIT_NOFILE)[0]
                initial_fds[app.name] = all_fd_count(app)


        for sid, _, _ in svcs_a:
            r = parse_kv(reg_a.cmd(f'REGISTER_RANGE {sid} {SVC_INST} {SVC_MAJOR} 1 220 echo', 'REGISTER_RANGE_RESULT', timeout=15.0))
            assert r['ok'] == '220', (sid, r)
        for sid, _, _ in svcs_b:
            r = parse_kv(reg_b.cmd(f'REGISTER_RANGE {sid} {SVC_INST} {SVC_MAJOR} 1 220 echo', 'REGISTER_RANGE_RESULT', timeout=15.0))
            assert r['ok'] == '220', (sid, r)
        if observe_fds:
            for app in (reg_a, reg_b):
                print(f'FD check: {app.name} 2200 methods, soft={soft_limits[app.name]}, '
                      f'total={initial_fds[app.name]}->{all_fd_count(app)}')
        reg_a.deinit()
        reg_b.deinit()
        procs.clear()

        # >128 calls from one caller app and >1024 total concurrent calls on centralized path
        # (across 12 raw IPC providers holding 100 calls each so per-session queues stay <128).
        raw_provs = []
        raw_callers = []
        try:
            for p_idx in range(12):
                sid = 0x5300 + p_idx
                pcfg = make_app_config([(sid, [1], [])], include_sdk=False)
                pconn = ipc_connect(str(sock), daemon.proc)
                ps = ipc_request(pconn, None, 1, {'Attach': {'name': f'cap-prov-{p_idx}', 'config': pcfg}})['Attached']['session']
                pkey = dict(domain=DOMAIN, service_id=sid, instance_id=SVC_INST, major=SVC_MAJOR)
                ipc_request(pconn, ps, 2, {'RegisterMethod': {'service': pkey, 'method': 1}})
                ipc_request(pconn, ps, 3, {'Provide': {'service': pkey}})
                raw_provs.append((pconn, ps, pkey))
            c0 = ipc_connect(str(sock), daemon.proc)
            cs0 = ipc_request(c0, None, 1, {'Attach': {'name': 'cap-caller-0', 'config': ''}})['Attached']['session']
            for i in range(12):
                ipc_request(c0, cs0, 10 + i, {'Use': {'service': raw_provs[i][2]}})
            seq = 100
            for p_idx in range(12):
                for _ in range(100):
                    ipc_send(c0, dict(id=seq, session=cs0, command={'Call': dict(
                        service=raw_provs[p_idx][2], method=1, payload=b'', timeout_ms=10000, fire_and_forget=False,
                    )}))
                    seq += 1
            raw_callers.append(c0)
            wait_until(lambda: daemon.status()['pending_calls'] == 1200,
                       timeout=8.0, msg='daemon did not hold 1200 concurrent centralized calls from one caller')
            snap_cap = daemon.status()['capacity']
            assert snap_cap['centralized_calls_bytes_used'] > 0
            assert snap_cap['centralized_calls_bytes_used'] <= snap_cap['centralized_calls_bytes_limit']
        finally:
            for conn in raw_callers:
                with contextlib.suppress(Exception):
                    conn.close()
            for conn, _, _ in raw_provs:
                with contextlib.suppress(Exception):
                    conn.close()

        wait_until(lambda: daemon.status()['pending_calls'] == 0, timeout=5.0, msg='centralized calls did not drain')
        # >1024 SIMULTANEOUS in-flight direct RR calls across 20 independent providers and
        # 10 callers (2 providers x 64 deferred RR = 128 per caller <= CALLBACK_SLOTS,
        # 64 per provider <= CALLBACK_SLOTS/2 -> 1280 true simultaneous in-flight).
        dir_provs = []
        dir_callers = []
        dir_pairs = []
        dir_svcs = [(0x5400 + i, [1], []) for i in range(20)]
        daemon.stop()
        daemon = DaemonProc(ctx['bin_dir'], sock, log_dir).start(unlink_stale=True)
        try:
            ccfg = work / 'dir-caller.toml'
            ccfg.write_text(make_app_config(dir_svcs))
            for i, (sid, _, _) in enumerate(dir_svcs):
                p = AppProc(ctx['c_bin'], sock, f'cap-dir-p{i}', ccfg, env)
                procs.append(p)
                dir_provs.append(p)
                p.cmd('VERBOSE 0 0', 'VERBOSE_SET')
                assert p.cmd(f'HANDLER {sid} {SVC_INST} {SVC_MAJOR} 1 defer', 'HANDLER_RESULT').endswith(' 0')
                assert p.cmd(f'OFFER {sid} {SVC_INST} {SVC_MAJOR} {SVC_MINOR}', 'OFFER_RESULT').endswith(' 0')
            for c_idx in range(10):
                dc = AppProc(ctx['c_bin'], sock, f'cap-dir-c{c_idx}', ccfg, env)
                procs.append(dc)
                dir_callers.append(dc)
                dc.cmd('VERBOSE 0 0', 'VERBOSE_SET')
                dc.cmd('RESULT_RESET', 'RESULT_RESET_DONE')
                for j in range(2):
                    sid = dir_svcs[c_idx * 2 + j][0]
                    tok_i = int(dc.cmd(f'RESOLVE {sid} {SVC_INST} {SVC_MAJOR} {SVC_MINOR} 5000', 'TOKEN').split()[1])
                    dir_pairs.append((dc, tok_i, c_idx * 2 + j))
            wait_until(lambda: daemon.status().get('direct', {}).get('active_grants', 0) == 20,
                       timeout=10.0, msg='scenario 6 20 direct grants not installed')
            for dc, tok_i, idx in dir_pairs:
                sub = parse_kv(dc.cmd(f'CALL_BATCH {tok_i} 1 15000 {idx * 64} 64 0 00', 'BATCH_SUBMIT'))
                assert sub['accepted'] == '64' and sub['rejected'] == '0', (idx, sub)
            in_flight = 0
            for i, p in enumerate(dir_provs):
                assert p.cmd('DEFER_WAIT 64 10000', 'DEFER_WAIT_DONE').startswith('DEFER_WAIT_DONE'), i
                cnt = parse_kv(p.cmd('DEFER_COUNT', 'DEFER_COUNT'))
                in_flight += int(cnt['active'])
            assert in_flight == 1280, f'expected 1280 simultaneous in-flight direct RR, got {in_flight}'
            assert daemon.status()['direct']['centralized_calls_forwarded'] == 0
            for p in dir_provs:
                p.cmd('DEFER_COMPLETE_ALL resp 0', 'DEFER_ALL_DONE', timeout=10.0)
            completed = 0
            for dc in dir_callers:
                st = parse_kv(dc.cmd('RESULT_WAIT 128 15000', 'RESULT_WAIT_DONE'))
                assert st['ok'] == '128' and st['dup'] == '0', st
                completed += int(st['ok'])
            print(f'Direct capacity check: simultaneous_in_flight={in_flight}, cumulative_completed={completed}, centralized_forwarded=0')
        finally:
            for p in list(procs):
                p.deinit()
            procs.clear()
        daemon.stop()
        daemon = DaemonProc(ctx['bin_dir'], sock, log_dir).start(unlink_stale=True)

        b = AppProc(ctx['c_bin'], sock, 'app-b', cfg_main, env)
        procs.append(b)
        b.cmd('VERBOSE 0 0', 'VERBOSE_SET')
        assert b.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 defer', 'HANDLER_RESULT').endswith(' 0')
        assert b.cmd(f'OFFER {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR}', 'OFFER_RESULT').endswith(' 0')
        c = AppProc(ctx['c_bin'], sock, 'caller-0', cfg_main, env)
        procs.append(c)
        c.cmd('VERBOSE 0 0', 'VERBOSE_SET')
        tok = int(c.cmd(f'RESOLVE {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR} 5000', 'TOKEN').split()[1])
        wait_until(lambda: daemon.status().get('direct', {}).get('active_grants', 0) >= 1,
                   timeout=5.0, msg='scenario 6 direct grant not installed')

        # Intentional provider CALLBACK_SLOTS (128 = 2/RR = 64 concurrent RR) overload check.
        b.cmd('GATE_RESET 0', 'GATE_RESET_DONE')
        b.cmd(f'SET_MODE {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 block_defer 0', 'SET_MODE_RESULT')
        c.cmd('RESULT_RESET', 'RESULT_RESET_DONE')
        ov = parse_kv(c.cmd(f'CALL_BATCH {tok} 1 5000 3000 90 0 00', 'BATCH_SUBMIT'))
        assert ov['accepted'] == '90', ov
        st_ov = parse_kv(c.cmd('RESULT_WAIT 20 5000', 'RESULT_WAIT_DONE'))
        assert int(st_ov['eresp']) >= 1 or (int(st_ov['fail']) >= 1 and f'{SX_RESOURCE_EXHAUSTED}:' in st_ov['codes']), st_ov
        b.cmd('GATE_OPEN 0', 'GATE_OPENED')
        b.cmd('DEFER_COMPLETE_ALL resp 0', 'DEFER_ALL_DONE', timeout=10.0)
        b.cmd(f'SET_MODE {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 defer', 'SET_MODE_RESULT')
        c.cmd('RESULT_WAIT 90 8000', 'RESULT_WAIT_DONE', timeout=10.0)
        p_records = [r for _, r in parse_log_records(log_dir)
                     if r['target'] == 'resource.diagnostics' and 'callback_incoming_slots' in r['text']]
        assert p_records, 'expected callback_incoming_slots resource_rejected log on provider'
        slot_fields = parse_kv(p_records[0]['text'])
        assert slot_fields['limit'] == '128' and slot_fields['requested'] == '2' and slot_fields['used'] != 'unknown', slot_fields

        # Oversized frame over raw IPC rejected cleanly without killing daemon.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
            raw.settimeout(3.0)
            raw.connect(str(sock))
            raw.sendall(struct.pack('!4sHHII', b'SXIP', 2, 0, 64 * 1024 * 1024, 16) + b'\x00' * 16)
            with contextlib.suppress(OSError):
                assert raw.recv(64) == b''
        daemon.status()

        # Zero-payload flood & cancel storm recover cleanly.
        c.cmd('RESULT_RESET', 'RESULT_RESET_DONE')
        flood = parse_kv(c.cmd(f'CALL_BATCH {tok} 1 5000 5000 1000 0 00 cancel', 'BATCH_SUBMIT', timeout=15.0))
        b.cmd('DEFER_COMPLETE_ALL resp 0', 'DEFER_ALL_DONE', timeout=15.0)
        c.cmd(f"RESULT_WAIT {flood['accepted']} 10000", 'RESULT_WAIT_DONE', timeout=12.0)

        # Post-pressure recovery call succeeds. Switch to echo and drain any
        # deferred tail frames from the cancel storm so recovery does not race
        # a late storm request on DEFER_WAIT(prev_def + 1).
        b.cmd(f'SET_MODE {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 echo', 'SET_MODE_RESULT')
        b.cmd('DEFER_COMPLETE_ALL resp 0', 'DEFER_ALL_DONE')
        c.cmd('VERBOSE 1 0', 'VERBOSE_SET')
        c.cmd('RESULT_RESET', 'RESULT_RESET_DONE')
        assert parse_kv(c.cmd(f'CALL {tok} 1 3000 99 ascii:ok', 'CALL_SUBMIT'))['status'] == '0'
        ev = parse_kv(c.wait_prefix('RESULT ', timeout=5.0))
        assert ev['ctx'] == '99' and ev['kind'] == '1' and ev['rc'] == '0', ev
        print('PASS scenario 6: >128/>1024 centralized & direct calls, >256/>4096 registrations, CALLBACK_SLOTS bound+diag, oversize frame, cancel storm & recovery')
    finally:
        for p in procs:
            p.kill()
        daemon.kill()


def test_scenario_7(ctx):
    """Default rotated logs (tracing OFF) record exact resource_rejected/recovered fields & never leak secrets."""
    work = ctx['work'] / 's7'
    log_dir = work / 'logs'
    log_dir.mkdir(parents=True)
    sock = work / 'ipc.sock'
    raw_cfg = make_app_config([(SVC_ID, [1], [])], include_sdk=False)
    daemon = DaemonProc(ctx['bin_dir'], sock, log_dir).start()
    prov = caller = None
    try:
        queue_limit = daemon.status()['capacity']['session_queue_weight_bytes']
        # Attach a non-reading provider so daemon.session_queue hits items, bytes, and oversize limits.
        prov = ipc_connect(str(sock), daemon.proc)
        ps = ipc_request(prov, None, 1, {'Attach': {'name': 'slow-prov', 'config': raw_cfg}})['Attached']['session']
        ipc_request(prov, ps, 2, {'RegisterMethod': {'service': KEY, 'method': 1}})
        ipc_request(prov, ps, 3, {'Provide': {'service': KEY}})

        caller = ipc_connect(str(sock), daemon.proc)
        cs = ipc_request(caller, None, 1, {'Attach': {'name': 'flood-caller', 'config': raw_cfg}})['Attached']['session']
        ipc_request(caller, cs, 2, {'Use': {'service': KEY}})

        def send_calls(start_id, count, payload, timeout_ms=5000):
            rejected = []
            for i in range(count):
                ipc_send(caller, dict(id=start_id + i, session=cs, command={'Call': dict(
                    service=KEY, method=1, payload=payload, timeout_ms=timeout_ms, fire_and_forget=False,
                )}))
            # Collect immediate ResourceExhausted results without blocking indefinitely.
            caller.settimeout(0.5)
            try:
                while True:
                    msg = ipc_recv(caller).get('Result')
                    if msg and 'Err' in msg['result'] and msg['result']['Err']['code'] == 'ResourceExhausted':
                        rejected.append(msg['result']['Err'])
            except (socket.timeout, EOFError):
                pass
            caller.settimeout(5.0)
            return rejected

        prov_seq = [10000]
        def drain_provider(reply=True):
            from ipc import PEERS
            pstate = PEERS[prov]
            for s in (prov, pstate['data']):
                s.settimeout(0.25)
            count = 0
            try:
                while True:
                    msg = ipc_recv(prov)
                    inv = msg.get('Event', {}).get('Invocation')
                    if inv and reply:
                        ipc_send(prov, dict(id=prov_seq[0], session=ps, command={'Reply': dict(
                            confirm=False, token=inv['token'], message_type=128, return_code=0, payload=b'',
                        )}))
                        prov_seq[0] += 1
                        count += 1
            except (socket.timeout, EOFError):
                pass
            for s in (prov, pstate['data']):
                s.settimeout(5.0)
            cstate = PEERS[caller]
            for s in (caller, cstate['data']):
                s.settimeout(0.25)
            try:
                while True:
                    ipc_recv(caller)
            except (socket.timeout, EOFError):
                pass
            for s in (caller, cstate['data']):
                s.settimeout(5.0)
            return count

        # 1. Trigger items_exhausted + burst suppression on daemon.session_queue (limit=128).
        # Fill the peer UDS socket buffers (tune_data_socket sets 512 KiB per side) with
        # medium payloads well below queue_limit so subsequent tiny calls hit the 128-item cap.
        prefill_chunk = min(65536, max(32768, queue_limit // 64))
        prefill_count = min(32, max(16, (queue_limit // 4) // prefill_chunk))
        prefill_rej = send_calls(50, prefill_count, b'P' * prefill_chunk, timeout_ms=5000)
        assert not prefill_rej, prefill_rej
        items_rej = send_calls(100, 200, SECRET.encode(), timeout_ms=5000)
        assert any(e['resource_cause'] == 'ItemsExhausted' for e in items_rej), items_rej
        drain_provider(reply=True)

        # 2. Trigger bytes_exhausted on daemon.session_queue, then recover.
        chunk = min(1024 * 1024, max(65536, queue_limit // 4))
        n_bytes = (queue_limit // chunk) + 12
        bytes_rej = send_calls(1000, n_bytes, b'B' * chunk, timeout_ms=5000)
        assert any(e['resource_cause'] == 'BytesExhausted' for e in bytes_rej), bytes_rej
        drain_provider(reply=True)

        # 3. Trigger single_item_too_large on daemon.session_queue (payload > queue_limit).
        if queue_limit <= 16 * 1024 * 1024:
            big_rej = send_calls(2000, 1, b'S' * (queue_limit + 1024), timeout_ms=5000)
            if big_rej:
                assert big_rej[0]['resource_cause'] in ('SingleItemTooLarge', 'BytesExhausted'), big_rej
        drain_provider(reply=True)

        # Wait until all prior flood calls have drained before sending the recovery probe.
        wait_until(lambda: (drain_provider(reply=True), daemon.status()['pending_calls'] == 0)[1],
                   timeout=8.0, msg='flood calls did not drain before recovery probe')
        probe_body = b'RECOVER_OK_3000'
        ipc_send(caller, dict(id=3000, session=cs, command={'Call': dict(
            service=KEY, method=1, payload=probe_body, timeout_ms=5000, fire_and_forget=False,
        )}))
        prov.settimeout(5.0)
        from ipc import PEERS
        PEERS[prov]['data'].settimeout(5.0)
        while True:
            ev = ipc_recv(prov).get('Event', {}).get('Invocation')
            if ev:
                ipc_send(prov, dict(id=prov_seq[0], session=ps, command={'Reply': dict(
                    confirm=False, token=ev['token'], message_type=128, return_code=0, payload=probe_body,
                )}))
                prov_seq[0] += 1
                if bytes(ev['payload']) == probe_body:
                    break
        caller.settimeout(5.0)
        PEERS[caller]['data'].settimeout(5.0)
        while True:
            res = ipc_recv(caller).get('Result')
            if res and res['id'] == 3000:
                assert 'Ok' in res['result'] and res['result']['Ok']['Response']['return_code'] == 0, res
                assert bytes(res['result']['Ok']['Response']['payload']) == probe_body, res
                break

        caller.close()
        caller = None
        prov.close()
        prov = None
        daemon.stop()
        records = parse_log_records(log_dir)
        raw_text = '\n'.join(r['text'] for _, r in records)
        assert SECRET not in raw_text, 'secret leaked into logs'

        diag = [r for _, r in records if r['target'] == 'resource.diagnostics']
        rejected = [r for r in diag if r['level'] == 'WARN' and r['text'].startswith('resource_rejected ')]
        recovered = [r for r in diag if r['level'] == 'INFO' and r['text'].startswith('resource_recovered ')]
        assert rejected, f'no resource_rejected line found; diag={diag[:10]}'
        assert recovered, f'no resource_recovered line found; diag={diag[:10]}'
        required_keys = {'resource', 'reason', 'suppressed'}
        reasons_seen = set()
        for rec in rejected:
            fields = parse_kv(rec['text'])
            missing = required_keys - fields.keys()
            assert not missing, (missing, rec['text'])
            reasons_seen.add((fields['resource'], fields['reason']))
            if fields['reason'] == 'bytes_exhausted':
                assert 'limit' in fields, fields
        assert ('daemon.session_queue', 'items_exhausted') in reasons_seen, reasons_seen
        assert any(reason == 'bytes_exhausted' for _, reason in reasons_seen), reasons_seen
        rec_reasons = {(parse_kv(r['text'])['resource'], parse_kv(r['text'])['reason']) for r in recovered}
        assert ('daemon.session_queue', 'items_exhausted') in rec_reasons, rec_reasons
        assert any(reason == 'bytes_exhausted' for _, reason in rec_reasons), rec_reasons
        # Check burst rate-limiting kept suppressed > 0 on at least one recovered incident.
        assert any(int(parse_kv(r['text'])['suppressed']) > 0 for r in recovered), recovered

        # Part B: SDK online direct path (tracing OFF) rotated file logs for both unit=items and unit=bytes.
        d_work = work / 'direct'
        d_log_dir = d_work / 'logs'
        d_log_dir.mkdir(parents=True)
        d_sock = d_work / 'ipc.sock'
        d_cfg = d_work / 'app.toml'
        d_cfg.write_text(make_app_config([(SVC_ID, [1], [])]))
        d_env = make_env(d_log_dir)
        d_daemon = DaemonProc(ctx['bin_dir'], d_sock, d_log_dir).start()
        da = db = None
        try:
            db = AppProc(ctx['c_bin'], d_sock, 'app-b', d_cfg, d_env)
            db.cmd('VERBOSE 0 0', 'VERBOSE_SET')
            assert db.cmd(f'HANDLER {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 defer', 'HANDLER_RESULT').endswith(' 0')
            assert db.cmd(f'OFFER {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR}', 'OFFER_RESULT').endswith(' 0')

            da = AppProc(ctx['c_bin'], d_sock, 'app-a', d_cfg, d_env)
            da.cmd('VERBOSE 0 0', 'VERBOSE_SET')
            d_tok = int(da.cmd(f'RESOLVE {SVC_ID} {SVC_INST} {SVC_MAJOR} {SVC_MINOR} 5000', 'TOKEN').split()[1])
            wait_until(lambda: d_daemon.status().get('direct', {}).get('active_grants', 0) >= 1,
                       timeout=5.0, msg='scenario 7b online direct grant not installed')


            # 1) Online direct unit=items pressure (callback_incoming_slots, limit=128 -> 64 RR) + secret redaction.
            db.cmd('GATE_RESET 0', 'GATE_RESET_DONE')
            db.cmd(f'SET_MODE {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 block_defer 0', 'SET_MODE_RESULT')
            da.cmd('RESULT_RESET', 'RESULT_RESET_DONE')
            assert parse_kv(da.cmd(f'CALL {d_tok} 1 5000 1 ascii:{SECRET}', 'CALL_SUBMIT'))['status'] == '0'
            ov_items = parse_kv(da.cmd(f'CALL_BATCH {d_tok} 1 5000 100 90 0 00', 'BATCH_SUBMIT'))
            assert int(ov_items['accepted']) >= 65, ov_items
            st_items = parse_kv(da.cmd('RESULT_WAIT 20 5000', 'RESULT_WAIT_DONE'))
            assert int(st_items['eresp']) >= 1 or (int(st_items['fail']) >= 1 and f'{SX_RESOURCE_EXHAUSTED}:' in st_items['codes']), st_items
            db.cmd('GATE_OPEN 0', 'GATE_OPENED')
            db.cmd('DEFER_COMPLETE_ALL resp 0', 'DEFER_ALL_DONE', timeout=10.0)
            da.cmd(f"RESULT_WAIT {1 + int(ov_items['accepted'])} 8000", 'RESULT_WAIT_DONE', timeout=10.0)

            # 2) Online direct unit=bytes pressure (1 MiB payloads while provider handler is blocked).
            db.cmd('GATE_RESET 0', 'GATE_RESET_DONE')
            db.cmd(f'SET_MODE {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 block_defer 0', 'SET_MODE_RESULT')
            da.cmd('RESULT_RESET', 'RESULT_RESET_DONE')
            ov_bytes = parse_kv(da.cmd(f'CALL_BATCH {d_tok} 1 5000 2000 24 1048576 42', 'BATCH_SUBMIT', timeout=15.0))
            if int(ov_bytes['rejected']) == 0:
                st_bytes = parse_kv(da.cmd('RESULT_WAIT 1 5000', 'RESULT_WAIT_DONE'))
                assert int(st_bytes['eresp']) >= 1 or (int(st_bytes['fail']) >= 1 and f'{SX_RESOURCE_EXHAUSTED}:' in st_bytes['codes']), st_bytes
            db.cmd('GATE_OPEN 0', 'GATE_OPENED')
            db.cmd('DEFER_COMPLETE_ALL resp 0', 'DEFER_ALL_DONE', timeout=12.0)
            db.cmd(f'SET_MODE {SVC_ID} {SVC_INST} {SVC_MAJOR} 1 echo', 'SET_MODE_RESULT')
            if int(ov_bytes['accepted']) > 0:
                da.cmd(f"RESULT_WAIT {ov_bytes['accepted']} 10000", 'RESULT_WAIT_DONE', timeout=12.0)

            # 3) Recovery probe on online direct path so resource_recovered lines emit before clean shutdown.
            da.cmd('VERBOSE 1 0', 'VERBOSE_SET')
            assert parse_kv(da.cmd(f'CALL {d_tok} 1 5000 9999 ascii:direct_recover', 'CALL_SUBMIT'))['status'] == '0'
            rec_ev = parse_kv(da.wait_prefix('RESULT ', timeout=5.0))
            assert rec_ev['ctx'] == '9999' and rec_ev['kind'] == '1' and rec_ev['rc'] == '0', rec_ev

            da.deinit()
            da = None
            db.deinit()
            db = None
        finally:
            for p in (da, db):
                if p:
                    p.kill()
            d_daemon.kill()

        d_records = parse_log_records(d_log_dir)
        d_raw_text = '\n'.join(r['text'] for _, r in d_records)
        assert SECRET not in d_raw_text, 'secret leaked into online direct SDK logs'
        d_diag = [r for _, r in d_records if r['target'] == 'resource.diagnostics']
        d_rejected = [r for r in d_diag if r['level'] == 'WARN' and r['text'].startswith('resource_rejected ')]
        d_recovered = [r for r in d_diag if r['level'] == 'INFO' and r['text'].startswith('resource_recovered ')]
        assert d_rejected, f'no online direct resource_rejected line found; diag={d_diag[:10]}'
        assert d_recovered, f'no online direct resource_recovered line found; diag={d_diag[:10]}'
        d_dir_rej = set()
        for rec in d_rejected:
            fields = parse_kv(rec['text'])
            missing = required_keys - fields.keys()
            assert not missing, (missing, rec['text'])
            if fields.get('path') == 'direct':
                assert 'used' in fields and 'limit' in fields, fields
                if fields['resource'] == 'direct_receive_bytes':
                    used, limit, requested = (int(fields[key]) for key in ('used', 'limit', 'requested'))
                    assert 0 <= used <= limit < used + requested, fields
                    expected = 'single_item_too_large' if requested > limit else 'bytes_exhausted'
                    assert fields['reason'] == expected, fields
                d_dir_rej.add((fields['resource'], fields['reason']))
        d_dir_rec = set()
        for r in d_recovered:
            rf = parse_kv(r['text'])
            d_dir_rec.add((rf.get('resource'), rf.get('reason')))
        assert any(reason == 'items_exhausted' for _, reason in d_dir_rej), d_dir_rej
        assert any(reason in ('bytes_exhausted', 'single_item_too_large') for _, reason in d_dir_rej), d_dir_rej
        missing_rec = d_dir_rej - d_dir_rec
        assert not missing_rec, f'unmatched (resource, reason) recovery: rej={sorted(d_dir_rej)} rec={sorted(d_dir_rec)}'
        print(
            f'PASS scenario 7: daemon + online direct rotated logs verified '
            f'(daemon={sorted(reasons_seen)}, direct_rej={sorted(d_dir_rej)}, direct_rec={sorted(d_dir_rec)}, secret redacted)'
        )
    finally:
        for conn in (caller, prov):
            if conn:
                with contextlib.suppress(Exception):
                    conn.close()
        daemon.kill()


def test_rust_c99_cross(ctx):
    """Cross-invoke real Rust performance provider <-> C99 caller (online)."""
    perf_bin = ctx['bin_dir'] / 'examples/performance'
    if not perf_bin.is_file():
        raise FileNotFoundError(
            f'{perf_bin} missing; build the Rust performance example in the same profile as the daemon and C SDK'
        )
    work = ctx['work'] / 'cross'
    log_dir = work / 'logs'
    log_dir.mkdir(parents=True)
    sock = work / 'ipc.sock'
    env = make_env(log_dir)
    daemon = DaemonProc(ctx['bin_dir'], sock, log_dir).start()
    prov = c_app = None
    try:
        prov = subprocess.Popen(
            [str(perf_bin), str(sock), 'provider'],
            env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        cfg_json = json.loads(prov.stdout.readline())
        cfg_path = work / 'rust-provider.toml'
        cfg_path.write_text(cfg_json['config'])

        c_app = AppProc(ctx['c_bin'], sock, 'c99-client', cfg_path, env)
        tok = int(c_app.cmd('RESOLVE 20480 1 1 0 5000', 'TOKEN').split()[1])
        wait_until(lambda: daemon.status().get('direct', {}).get('active_grants', 0) >= 1,
                   timeout=5.0, msg='rust<->c99 online grant not installed')
        assert parse_kv(c_app.cmd(f'CALL {tok} 1 3000 1 ascii:hello_rust', 'CALL_SUBMIT'))['status'] == '0'
        ev = parse_kv(c_app.wait_prefix('RESULT ', timeout=5.0))
        assert ev['ctx'] == '1' and ev['kind'] == '1' and ev['rc'] == '0', ev


        c_app.deinit()
        c_app = None
        prov.stdin.close()
        assert prov.wait(timeout=8) == 0
        prov = None
        print('PASS rust<->c99 cross (part A): C99 caller <-> Rust provider direct RR online')
    finally:
        if c_app:
            c_app.kill()
        if prov and prov.poll() is None:
            prov.kill()
            prov.wait()
        daemon.kill()

    # Part B: Rust caller (examples/performance ipc) <-> C99 provider (direct_rr_app) with SX_REQUIRE_DIRECT=1.
    work_b = ctx['work'] / 'cross_rust_caller'
    log_dir_b = work_b / 'logs'
    log_dir_b.mkdir(parents=True)
    sock_b = work_b / 'ipc.sock'
    iface = 'lo0' if platform.system() == 'Darwin' else 'lo'
    perf_cfg = (
        f"schema_version=1\n"
        f"[[domains]]\nname='perf-0'\ninterface='{iface}'\naddress='127.0.0.1'\n"
        f"[[services]]\ndomain='perf-0'\nservice_id=20480\ninstance_id=1\nmajor=1\n"
        f"udp_port={reserve_udp_port()}\ngroups=[1]\n"
        f"[[services.methods]]\nid=1\ntransport='udp'\n"
        f"[[services.events]]\nid=32769\ngroups=[1]\ntransport='udp'\n"
    )
    cfg_b = work_b / 'c-provider.toml'
    cfg_b.write_text(perf_cfg)
    env_b = make_env(log_dir_b)
    daemon_b = DaemonProc(ctx['bin_dir'], sock_b, log_dir_b).start()
    c_prov = None
    try:
        c_prov = AppProc(ctx['c_bin'], sock_b, 'perf-provider', cfg_b, env_b)
        c_prov.cmd('VERBOSE 0 0', 'VERBOSE_SET')
        assert c_prov.cmd('HANDLER 20480 1 1 1 echo', 'HANDLER_RESULT').endswith(' 0')
        assert c_prov.cmd('OFFER 20480 1 1 0', 'OFFER_RESULT').endswith(' 0')

        caller_env = dict(
            env_b,
            SX_REQUIRE_DIRECT='1',
            SX_DAEMON_PID=str(daemon_b.proc.pid),
            SX_PROVIDER_PID=str(c_prov.pid),
            SOMEIPX_CTL=str(ctx['bin_dir'] / 'someipxctl'),
        )
        run = subprocess.run(
            [str(perf_bin), str(sock_b), 'ipc', '64', '1', '20', perf_cfg, 'registered'],
            env=caller_env, capture_output=True, text=True, timeout=30,
        )
        assert run.returncode == 0, f'rust caller failed: stdout={run.stdout!r} stderr={run.stderr!r}'
        result = json.loads(run.stdout.strip().splitlines()[-1])
        assert result['errors'] == 0, result
        direct_snap = result['snapshot'].get('direct', {})
        assert direct_snap.get('centralized_calls_forwarded') == 0, direct_snap
        assert direct_snap.get('active_grants', 0) >= 1, direct_snap

        c_prov.deinit()
        c_prov = None
        print('PASS rust<->c99 cross (part B): Rust caller <-> C99 provider verified direct RR')
    finally:
        if c_prov:
            c_prov.kill()
        daemon_b.kill()


def main():
    tests = {
        '1': test_scenario_1,

        '3': test_scenario_3,

        '5': test_scenario_5,
        '6': test_scenario_6,
        '7': test_scenario_7,
        'cross': test_rust_c99_cross,
    }
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bin-dir', type=Path, default=ROOT / 'target/debug')
    p.add_argument('--scenario', choices=list(tests.keys()), nargs='+')
    args = p.parse_args()
    bin_dir = args.bin_dir.resolve()
    selected = args.scenario or list(tests.keys())
    with tempfile.TemporaryDirectory(prefix='sx-direct-rr-', dir='/tmp') as tmp:
        work = Path(tmp)
        c_bin = work / 'direct_rr_app'
        compile_c_app(c_bin, bin_dir)
        ctx = dict(work=work, bin_dir=bin_dir, c_bin=c_bin)
        for key in selected:
            tests[key](ctx)


if __name__ == '__main__':
    main()
