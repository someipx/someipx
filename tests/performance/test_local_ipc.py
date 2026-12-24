import io
import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[2] / 'scripts'


class LocalBenchmarkTests(unittest.TestCase):
    def test_direct_path_requires_all_grants_and_no_forwarding(self):
        mod = runpy.run_path(str(SCRIPTS / 'performance.py'))
        verify = mod['verify_online_direct']
        verify_zero = mod['verify_zero_direct_grants']
        direct = {'active_grants': 4, 'centralized_calls_forwarded': 0}
        row = {'snapshot': {'direct': direct}}
        self.assertTrue(verify(row, 4)['verified'])
        self.assertFalse(verify(row, 1)['verified'])
        direct['centralized_calls_forwarded'] = 1
        self.assertFalse(verify(row, 4)['verified'])
        self.assertFalse(verify({'snapshot': {}}, 4)['verified'])

        ok_event_row = {
            'snapshot': {'direct': {'active_grants': 0}},
            'direct_bypass_check': {
                'before_active_grants': 0,
                'after_active_grants': 0,
                'verified_zero_direct_grants': True,
            },
        }
        self.assertTrue(verify_zero(ok_event_row)['verified'])
        bad_event_row = dict(ok_event_row, snapshot={'direct': {'active_grants': 1}})
        self.assertFalse(verify_zero(bad_event_row)['verified'])

    def test_matching_drivers_alternate_and_unmatched_drivers_are_rejected(self):
        main = runpy.run_path(str(SCRIPTS / 'performance.py'))['main']
        measured = []

        def measure(directory, case, workers, completion, log_mode='console-error'):
            measured.append((directory.name, case, completion, log_mode))
            return {'operations_per_second': 100}

        with tempfile.TemporaryDirectory() as root:
            a, b = [Path(root) / name for name in ('a', 'b')]
            for directory in (a, b):
                directory.mkdir()
                for file in ['someipxd', 'performance', 'driver.sha256']:
                    (directory / file).write_text(file)
            output = Path(root) / 'results.json'
            args = ['performance.py', '--build', str(a), str(b), '--scenario', 'ipc',
                    '--ipc-completion', 'registered', '--payload-bytes', '64', '--clients', '1', '--rounds', '2', '--output', str(output)]
            with patch.object(sys, 'argv', args), patch.dict(main.__globals__, measure=measure), \
                    patch('sys.stdout', io.StringIO()), patch('sys.stderr', io.StringIO()) as errors:
                main()
                (b / 'driver.sha256').write_text('different')
                with self.assertRaises(SystemExit):
                    main()
                self.assertIn("same benchmark driver source", errors.getvalue())
            self.assertEqual(measured, [(name, ('ipc', 64, 1, 5000), 'registered', 'console-error') for name in 'abba'])
            builds = json.loads(output.read_text())['builds']
            self.assertEqual([[row['round'] for row in build['rows']] for build in builds],
                             [[1, 2], [1, 2]])

    def test_log_mode_forwarded_to_measure(self):
        mod = runpy.run_path(str(SCRIPTS / 'performance.py'))
        main = mod['main']
        measured = []

        def measure(directory, case, workers, completion, log_mode='console-error'):
            measured.append((directory.name, log_mode))
            return {'operations_per_second': 100}

        with tempfile.TemporaryDirectory() as root:
            a, b = [Path(root) / name for name in ('a', 'b')]
            for directory in (a, b):
                directory.mkdir()
                for file in ['someipxd', 'performance', 'driver.sha256']:
                    (directory / file).write_text(file)
            output = Path(root) / 'results.json'
            args = ['performance.py', '--build', str(a), str(b),
                    '--log-mode', 'default-file',
                    '--scenario', 'ipc', '--ipc-completion', 'registered',
                    '--payload-bytes', '64', '--clients', '1', '--rounds', '2',
                    '--output', str(output)]
            with patch.object(sys, 'argv', args), patch.dict(main.__globals__, measure=measure), \
                    patch('sys.stdout', io.StringIO()), patch('sys.stderr', io.StringIO()):
                main()
            self.assertEqual(measured, [
                ('a', 'default-file'), ('b', 'default-file'),
                ('b', 'default-file'), ('a', 'default-file'),
            ])

    def test_summary_uses_worst_client_and_per_round_total_cpu(self):
        path = SCRIPTS / 'summarize-performance.py'
        summarize = runpy.run_path(str(path))['summarize']
        rows = []
        for index, (daemon, app) in enumerate([(1, 8), (5, 2), (4, 6)], 1):
            latencies = [dict(p50_us=n, p95_us=n+1, p99_us=n+2) for n in [index, 8-index]]
            rows.append(dict(mode='ipc', payload_bytes=64, clients=2, round=index,
                             errors=0, operations_per_second=100, latencies=latencies,
                             daemon_cpu_us_per_op=daemon, app_cpu_us_per_op=app,
                             daemon_cpu_percent_measured=20, daemon_rss_kib=3000,
                             daemon_threads=5))
        report = dict(rows=rows, build='test', driver_sha256='d', daemon_sha256='a',
                      driver_source_sha256='s')
        result = summarize(path, report)['rows'][0]
        self.assertEqual(result['total_cpu_us_per_op'], 9)
        self.assertEqual(result['worst_client_p99_us'], 8)
        # Identical cases from different public completion APIs are distinct samples.
        report['rows'] = [dict(r, ipc_completion=mode) for mode in ('async', 'registered') for r in rows]
        self.assertEqual([r['ipc_completion'] for r in summarize(path, report)['rows']],
                         ['async', 'registered'])
        report['rows'] = rows
        rows[-1]['round'] = 2
        with self.assertRaises(AssertionError):
            summarize(path, report)

    def test_paired_ipc_uses_matching_rounds_and_rejects_missing_rows(self):
        paired = runpy.run_path(str(SCRIPTS / 'summarize-performance.py'))['paired_ipc']
        def row(i, value):
            return dict(mode='ipc', ipc_completion='async', payload_bytes=64, clients=1,
                        samples_per_client=100, elapsed_seconds=5.5, round=i,
                        pooled_latency=dict.fromkeys(('p50_us','p95_us','p99_us'), value),
                        operations_per_second=200, app_cpu_us_per_op=0, daemon_cpu_us_per_op=0)
        data = dict(rounds=2, builds=[dict(rows=[row(1,100),row(2,200)]),
                                      dict(rows=[row(2,150),row(1,50)])])
        result, = paired(data)
        self.assertEqual(result['metrics']['p50_us']['paired_change_percent'], -37.5)
        self.assertEqual(result['metrics']['p50_us']['pairs_decreased'], 2)
        self.assertIsNone(result['metrics']['total_cpu_us_per_op']['paired_change_percent'])
        data['builds'][1]['rows'].pop()
        with self.assertRaises(ValueError):
            paired(data)
