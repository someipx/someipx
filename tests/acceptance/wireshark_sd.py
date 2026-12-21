#!/usr/bin/env python3
"""Capture actual SD batching fixture on loopback; verify with the installed TShark.

Requires tcpdump access. The BPF filter is restricted to the reserved test source
port and loopback source. No synthetic IP/UDP headers or payload edits are used.
"""
import argparse
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
TEST = 'sd_batches_find_offer_and_shutdown_with_shared_options_and_bounded_size'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--tshark', required=True)
    parser.add_argument('--cargo', default=str(Path.home() / '.cargo/bin/cargo'))
    parser.add_argument('--interface', default='lo0' if os.uname().sysname == 'Darwin' else 'lo')
    parser.add_argument('--port', type=int, default=30490, help='SD source port; 0 requests an ephemeral port')
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    version = subprocess.check_output([args.tshark, '--version'], text=True).splitlines()[0]
    with (args.output / 'build.log').open('w') as log:
        subprocess.run([args.cargo, 'test', '--locked', '-p', 'someipx-transport', '--test', 'network', '--no-run'], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as lease:
        lease.bind(('127.0.0.1', args.port)); port = lease.getsockname()[1]
        capture = subprocess.Popen(['tcpdump', '--immediate-mode', '-n', '-U', '-i', args.interface, '-w', str(args.output / 'batched.pcap'), f'udp and src host 127.0.0.1 and src port {port}'], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        capture_lines = []
        try:
            deadline = time.monotonic() + 5
            while True:
                assert capture.poll() is None, 'tcpdump exited before ready'
                remaining = deadline - time.monotonic()
                assert remaining > 0, 'tcpdump readiness timeout'
                ready, _, _ = select.select([capture.stderr], [], [], remaining)
                if ready:
                    line = capture.stderr.readline(); capture_lines.append(line)
                    if b'listening on' in line: break
            lease.close()
            env = dict(os.environ, SOMEIPX_SD_CAPTURE_PORT=str(port))
            with (args.output / 'fixture.log').open('w') as log:
                subprocess.run([args.cargo, 'test', '--locked', '-p', 'someipx-transport', '--test', 'network', TEST, '--', '--exact'], cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
            # Allow BPF/tcpdump to drain the four packets before closing its file.
            time.sleep(.25)
        finally:
            capture.send_signal(signal.SIGINT)
            _, tail = capture.communicate(timeout=5)
            capture_lines.append(tail)
            (args.output / 'capture.log').write_bytes(b''.join(capture_lines))
    base = [args.tshark, '-r', str(args.output / 'batched.pcap'), '-d', f'udp.port=={port},someip', '-Y', 'someipsd']
    fields = ['frame.number', 'someipsd.length_entriesarray', 'someipsd.length_optionsarray', 'someipsd.entry.type', 'someipsd.entry.ttl', 'someip.sessionid', '_ws.col.Info', 'udp.length']
    command = base + ['-T', 'fields', '-E', 'separator=\t']
    for field in fields: command += ['-e', field]
    table = subprocess.check_output(command, text=True)
    (args.output / 'tshark-fields.tsv').write_text(table)
    details = subprocess.check_output(base + ['-V'], text=True)
    (args.output / 'tshark-details.txt').write_text(details)
    rows = [line.split('\t') for line in table.splitlines()]
    assert len(rows) == 4, table
    assert [int(row[5], 0) for row in rows] == [1, 2, 3, 4], table
    assert sum(int(row[1]) // 16 for row in rows[:2]) == 102, table
    assert sum(int(row[1]) // 16 for row in rows[2:]) == 100, table
    assert all(int(row[2]) == 12 and int(row[7]) <= 1424 for row in rows), table
    assert 'Unknown Entry' not in details and '[Malformed Packet' not in details
    assert 'Find Service Entry' in details and 'Stop Offer Service Entry' in details
    baseline_unknown = None
    if args.baseline:
        before = subprocess.check_output([args.tshark, '-r', str(args.baseline), '-Y', 'someipsd.entry.type == 0', '-c', '1', '-V'], text=True)
        (args.output / 'baseline-find-ttl-zero.txt').write_text(before)
        assert 'TTL: 0' in before
        baseline_unknown = 'Unknown Entry' in before
    automatic_decode = None
    if port == 30490:
        automatic_decode = subprocess.check_output([args.tshark, '-r', str(args.output / 'batched.pcap'), '-Y', 'someipsd', '-T', 'fields', '-e', 'frame.number'], text=True)
        assert len(automatic_decode.splitlines()) == 4, automatic_decode
    summary = {'automatic_decode': automatic_decode is not None, 'tshark': version, 'source_port': port, 'interface': args.interface, 'actual_capture': True, 'find_ttl': 1, 'find_and_offer_entries': 102, 'find_and_offer_packets': 2, 'stop_offer_entries': 100, 'stop_offer_packets': 2, 'option_bytes_per_packet': 12, 'max_someip_bytes': 1416, 'unknown_entry': False, 'baseline_unknown_entry': baseline_unknown}
    (args.output / 'result.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__': main()
