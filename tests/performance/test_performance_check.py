"""Exercise the same JSON input, output and exit statuses as CI."""
import io
import json
import os
import runpy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[2] / 'scripts'


def measurement(size, completion, index):
    samples = 3000 if size == 65536 else 30000
    latency = dict(samples=samples, p50_us=100, p95_us=150, p99_us=200)
    return dict(mode='ipc', ipc_completion=completion, payload_bytes=size, round=index,
                clients=1, samples_per_client=samples, warmup_per_client=50, ipc_max_rps=None,
                log_mode='console-error', errors=0, elapsed_seconds=3,
                snapshot=dict(direct=dict(active_grants=1, centralized_calls_forwarded=0)),
                direct_path=dict(verified=True), latencies=[latency], pooled_latency=latency,
                operations_per_second=4500 if size == 65536 else 10000,
                daemon_cpu_us_per_op=0, app_cpu_us_per_op=100, daemon_cpu_percent_measured=0,
                daemon_threads=9, daemon_rss_kib=8192, provider_rss_kib=20480)


def build(name):
    return dict(build=name, system='Linux', os='Linux-aarch64', machine='aarch64',
                cpu={'CPU implementer': ['0x41'], 'CPU part': ['0xd08']},
                logical_cpus=4, governors=['ondemand'], workers=None, log_mode='console-error',
                metadata=None, driver_source_sha256='driver', driver_sha256=name, daemon_sha256=name,
                rows=[measurement(size, completion, i) for size in (64, 1400, 65536)
                      for completion in ('async', 'registered') for i in range(1, 6)])


class PerformanceCheckTests(unittest.TestCase):
    def check(self, builds, code):
        mode = 'relative' if len(builds) == 2 else 'arm64-q01'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'raw.json'
            path.write_text(json.dumps(dict(rounds=5, builds=builds)))
            result = subprocess.run([sys.executable, SCRIPTS / 'summarize-performance.py',
                                     '--check', mode, path], capture_output=True, text=True)
        self.assertEqual(result.returncode, code, result.stderr)
        if code == 2:
            self.assertIn('invalid benchmark report', result.stderr)
            return
        report = json.loads(result.stdout)
        self.assertEqual(report['check']['passed'], code == 0)
        return report['check']['failures']

    def test_reference_runner_emits_a_checkable_matrix_and_rejects_overrides(self):
        main = runpy.run_path(str(SCRIPTS / 'performance.py'))['main']

        def measure(directory, case, workers, completion, log_mode):
            mode, size, clients, samples = case
            self.assertEqual((mode, clients), ('ipc', 1))
            row = measurement(size, completion, 0)
            self.assertEqual(samples, row['samples_per_client'])
            return row

        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ), \
                patch.dict(main.__globals__, measure=measure), patch('sys.stdout', io.StringIO()), \
                patch('sys.stderr', io.StringIO()):
            os.environ.pop('SX_IPC_MAX_RPS', None)
            dirs = [Path(tmp) / name for name in ('a', 'b')]
            for directory in dirs:
                directory.mkdir()
                for name in ('someipxd', 'performance', 'driver.sha256'):
                    (directory / name).write_text(name)
            output = Path(tmp) / 'ipc.json'
            args = ['performance.py', '--scenario', 'ipc-reference', '--build', *map(str, dirs),
                    '--output', str(output)]
            with patch.object(sys, 'argv', args):
                main()
            data = json.loads(output.read_text())
            self.assertEqual(data['rounds'], 5)
            self.check(data['builds'], 0)
            for options in (['--rounds', '4'], ['--samples', '8'], ['--workers', '1']):
                with patch.object(sys, 'argv', args + options), self.assertRaises(SystemExit):
                    main()
            os.environ['SX_IPC_MAX_RPS'] = '2000'
            with patch.object(sys, 'argv', args), self.assertRaises(SystemExit):
                main()

    def test_signed_limits_outliers_and_rss_floor(self):
        a, b = build('a'), build('b')
        for row in b['rows'][:5]:
            row.update(operations_per_second=9000, app_cpu_us_per_op=110, daemon_rss_kib=9216)
            row['pooled_latency'].update(p50_us=110, p99_us=240)
        b['rows'][0].update(operations_per_second=100, provider_rss_kib=50000)
        self.check([a, b], 0)
        for row in b['rows'][:4]:
            row.update(operations_per_second=8999, app_cpu_us_per_op=111,
                       daemon_rss_kib=9217, provider_rss_kib=23000)
            row['pooled_latency'].update(p50_us=111, p99_us=241)
        failures = self.check([a, b], 1)
        self.assertEqual(len(failures), 6)
        for name in ('operations_per_second', 'p50_us', 'p99_us', 'total_cpu_us_per_op',
                     'daemon_rss_kib', 'provider_rss_kib'):
            self.assertTrue(any(name in message for message in failures))

    def test_three_worse_pairs_are_not_enough(self):
        a, b = build('a'), build('b')
        for row in b['rows'][:3]:
            row['operations_per_second'] = 7500
        b['rows'].reverse()
        self.check([a, b], 0)

    def test_q01_boundaries_and_single_round_rss(self):
        b = build('b')
        for row in b['rows'][-5:]:
            row['pooled_latency']['p50_us'] = 150
        self.check([b], 0)
        for row in b['rows'][:5]:
            row['pooled_latency']['p50_us'] = 101
            row['operations_per_second'] = 9999
        for row in b['rows'][-5:]:
            row['operations_per_second'] = 4499
        b['rows'][8]['provider_rss_kib'] += 1
        self.assertEqual(len(self.check([b], 1)), 4)
        b['governors'] = ['performance']
        self.check([b], 2)

    def test_incomplete_incomparable_or_unhealthy_runs_never_pass(self):
        a = build('a')
        for change in (lambda b: b.update(machine='x86_64'),
                       lambda b: b.update(driver_source_sha256='different'),
                       lambda b: b['rows'].pop(),
                       lambda b: b['rows'][0].update(round=2),
                       lambda b: b['rows'][0].update(errors=1),
                       lambda b: b['rows'][0].update(timeouts=1),
                       lambda b: b['rows'][0].update(drops=1),
                       lambda b: b['rows'][0].update(ipc_max_rps=5000),
                       lambda b: b['rows'][0].update(samples_per_client=1),
                       lambda b: b['rows'][0].update(app_cpu_us_per_op=0),
                       lambda b: b['rows'][0].update(operations_per_second=float('nan')),
                       lambda b: b['rows'][0].pop('provider_rss_kib'),
                       lambda b: b['rows'][0]['direct_path'].update(verified=False),
                       lambda b: b['rows'][0]['snapshot']['direct'].update(centralized_calls_forwarded=1)):
            with self.subTest(change=change):
                b = build('b')
                change(b)
                self.check([a, b], 2)
