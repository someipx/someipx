#!/usr/bin/env python3
"""Aggregate repeated runs; never pool percentiles from different clients."""
import argparse
import collections
import hashlib
import json
import math
import pathlib
import statistics
import sys


def summarize(path, report):
    groups = collections.defaultdict(list)
    for row in report['rows']:
        assert row['errors'] == 0
        groups[(row['mode'], row.get('ipc_completion'), row['payload_bytes'], row['clients'])].append(row)
    result = []
    for (mode, completion, size, clients), rows in groups.items():
        assert sorted(r['round'] for r in rows) == list(range(1, len(rows) + 1))
        median = lambda values: statistics.median(values)
        def cv_percent(values):
            mean = statistics.mean(values)
            return round(statistics.stdev(values) / mean * 100.0, 2) if len(values) > 1 and mean > 0 else 0.0
        ops = [r['operations_per_second'] for r in rows]
        worst_p50 = [max(x['p50_us'] for x in r['latencies']) for r in rows]
        worst_p99 = [max(x['p99_us'] for x in r['latencies']) for r in rows]
        result.append(dict(
            mode=mode, ipc_completion=completion, payload_bytes=size, clients=clients,
            operations_per_second=median(ops),
            throughput_min=min(ops),
            throughput_max=max(ops),
            throughput_cv_percent=cv_percent(ops),
            worst_client_p50_us=median(worst_p50),
            worst_client_p50_cv_percent=cv_percent(worst_p50),
            worst_client_p95_us=median([max(x['p95_us'] for x in r['latencies']) for r in rows]),
            worst_client_p99_us=median(worst_p99),
            worst_client_p99_cv_percent=cv_percent(worst_p99),
            daemon_cpu_us_per_op=median([r['daemon_cpu_us_per_op'] for r in rows]),
            app_cpu_us_per_op=median([r['app_cpu_us_per_op'] for r in rows]),
            total_cpu_us_per_op=median([r['app_cpu_us_per_op'] + r['daemon_cpu_us_per_op'] for r in rows]),
            daemon_cpu_percent=median([r['daemon_cpu_percent_measured'] for r in rows]),
            daemon_rss_kib=median([r['daemon_rss_kib'] for r in rows]),
            provider_rss_kib=median([r['provider_rss_kib'] for r in rows]) if all('provider_rss_kib' in r for r in rows) else None,
            daemon_threads=median([r['daemon_threads'] for r in rows]),
            errors=sum(r['errors'] for r in rows),
            timeouts=sum(r.get('timeouts', 0) for r in rows),
            drops=sum(r.get('drops', 0) for r in rows),
        ))
    return dict(build=report['build'], driver_sha256=report['driver_sha256'],
                source=str(path), source_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                daemon_sha256=report['daemon_sha256'],
                driver_source_sha256=report['driver_source_sha256'], rows=result)


def paired_ipc(data):
    """Pair identical IPC cases by round. Percentiles come from all raw client samples."""
    if len(data['builds']) != 2:
        return []
    def by_case(build):
        grouped = collections.defaultdict(dict)
        for row in build['rows']:
            if not row.get('pooled_latency') or row['mode'] != 'ipc':
                continue
            key = (row['ipc_completion'], row['payload_bytes'], row['clients'], row['samples_per_client'])
            assert row['round'] not in grouped[key]
            grouped[key][row['round']] = row
        return grouped
    before, after = map(by_case, data['builds'])
    if before.keys() != after.keys():
        raise ValueError('different IPC cases in the paired builds')
    results = []
    for (completion, size, clients, samples), left in before.items():
        right = after[(completion, size, clients, samples)]
        if sorted(left) != list(range(1, data['rounds'] + 1)) or right.keys() != left.keys():
            raise ValueError('paired IPC comparison needs every round from both builds')
        measurements = {
            name: (lambda row, key=name: row['pooled_latency'][key])
            for name in ('p50_us', 'p95_us', 'p99_us')
        }
        measurements['operations_per_second'] = lambda row: row['operations_per_second']
        measurements['total_cpu_us_per_op'] = lambda row: row['app_cpu_us_per_op'] + row['daemon_cpu_us_per_op']
        for key in ('daemon_rss_kib', 'provider_rss_kib'):
            if all(key in row for group in (left, right) for row in group.values()):
                measurements[key] = lambda row, key=key: row[key]
        metrics = {}
        for name, read in measurements.items():
            a = [read(left[i]) for i in sorted(left)]
            b = [read(right[i]) for i in sorted(left)]
            # Coarse CPU clocks on short smoke runs can produce zero.
            changes = [100 * (y / x - 1) for x, y in zip(a, b) if x > 0]
            def cv(values):
                mean = statistics.mean(values)
                return round(statistics.stdev(values) / mean * 100.0, 2) if len(values) > 1 and mean > 0 else 0.0
            metrics[name] = {
                'before_median': statistics.median(a), 'after_median': statistics.median(b),
                'before_cv_percent': cv(a), 'after_cv_percent': cv(b),
                'paired_change_percent': statistics.median(changes) if len(changes) == len(a) else None,
                'pairs_increased': sum(y > x for x, y in zip(a, b)),
                'pairs_decreased': sum(y < x for x, y in zip(a, b)),
            }
        results.append(dict(ipc_completion=completion, payload_bytes=size, clients=clients,
                            samples_per_client=samples, pairs=len(left),
                            minimum_run_seconds=min(r['elapsed_seconds'] for g in (left, right) for r in g.values()),
                            metrics=metrics))
    return results


# Signed bounds on the median of paired changes. Only throughput has a lower bound.
RELATIVE_LIMITS = dict(operations_per_second=-10, p50_us=10, p99_us=20,
                       total_cpu_us_per_op=10, daemon_rss_kib=10, provider_rss_kib=10)


def validate_reference(data, check):
    from performance import REFERENCE_COMPLETIONS, REFERENCE_SAMPLES, verify_online_direct

    builds = data['builds']
    rounds = data['rounds']
    if len(builds) != (2 if check == 'relative' else 1) or type(rounds) is not int or rounds < 5:
        raise ValueError('need at least five rounds and two builds for relative or one for arm64-q01')
    if check == 'arm64-q01':
        host = builds[0]
        if not (host['system'] == 'Linux' and host['machine'] == 'aarch64'
                and host['logical_cpus'] == 4 and host['governors'] == ['ondemand']
                and host['cpu']['CPU implementer'] == ['0x41'] and host['cpu']['CPU part'] == ['0xd08']):
            raise ValueError('arm64-q01 requires the four-core Linux ARM64 Cortex-A72 ondemand node')
    else:
        baseline, candidate = builds
        if baseline['build'] == candidate['build']:
            raise ValueError('use distinct baseline and candidate directories')
        for field in ('driver_source_sha256', 'os', 'machine', 'system', 'cpu', 'logical_cpus'):
            if baseline[field] != candidate[field]:
                raise ValueError(f'mismatched {field}')
        if baseline.get('governors') != candidate.get('governors'):
            raise ValueError('mismatched CPU governors')
        for field in ('profile', 'toolchain', 'ipc_backend'):
            if (baseline['metadata'] or {}).get(field) != (candidate['metadata'] or {}).get(field):
                raise ValueError(f'mismatched {field}')

    for build in builds:
        if not build['driver_source_sha256'] or build['workers'] is not None or build['log_mode'] != 'console-error':
            raise ValueError('need driver identity, default workers and console-error logging')
        if len(build['rows']) != rounds * len(REFERENCE_SAMPLES) * len(REFERENCE_COMPLETIONS):
            raise ValueError('incomplete reference matrix')
        expected = {(completion, size, i) for completion in REFERENCE_COMPLETIONS
                    for size in REFERENCE_SAMPLES for i in range(1, rounds + 1)}
        for row in build['rows']:
            case = row['ipc_completion'], row['payload_bytes'], row['round']
            if case not in expected:
                raise ValueError(f'unexpected or duplicate case {case}')
            expected.remove(case)
            samples = REFERENCE_SAMPLES[row['payload_bytes']]
            if (row['mode'] != 'ipc' or row['clients'] != 1 or row['ipc_max_rps'] is not None
                    or row['samples_per_client'] != samples or row['warmup_per_client'] != 50
                    or row['log_mode'] != build['log_mode'] or row['errors'] != 0
                    or row.get('timeouts', 0) != 0 or row.get('drops', 0) != 0
                    or row['direct_path']['verified'] is not True or not verify_online_direct(row, 1)['verified']):
                raise ValueError(f'invalid IPC workload, errors or direct path in {case}')
            latency = row['pooled_latency']
            if (row['latencies'] != [latency] or latency['samples'] != samples
                    or not 0 < latency['p50_us'] <= latency['p95_us'] <= latency['p99_us']
                    or not math.isfinite(latency['p99_us'])):
                raise ValueError(f'invalid latency samples in {case}')
            for key in ('operations_per_second', 'elapsed_seconds', 'daemon_rss_kib', 'provider_rss_kib',
                        'app_cpu_us_per_op', 'daemon_cpu_us_per_op', 'daemon_cpu_percent_measured'):
                value = row[key]
                if (type(value) not in (int, float) or not math.isfinite(value) or value < 0
                        or (value == 0 and not key.startswith('daemon_cpu_'))):
                    raise ValueError(f'invalid {key} in {case}')


def relative_failures(paired):
    failures = []
    for row in paired:
        for name, limit in RELATIVE_LIMITS.items():
            stats = row['metrics'][name]
            delta = stats['paired_change_percent']
            worse = stats['pairs_decreased' if limit < 0 else 'pairs_increased']
            exceeded = delta < limit if limit < 0 else delta > limit
            if not exceeded or math.isclose(delta, limit, rel_tol=1e-12):
                continue
            if worse * 5 < row['pairs'] * 4:
                continue
            if name.endswith('_rss_kib') and stats['after_median'] - stats['before_median'] <= 1024:
                continue
            failures.append(f"{row['ipc_completion']} {row['payload_bytes']} B {name}: "
                            f"{delta:+.2f}% (limit {limit:+d}%, {worse}/{row['pairs']} worse)")
    return failures


def q01_failures(report):
    failures = []
    for row in report['rows']:
        size = row['payload_bytes']
        label = f"{row['ipc_completion']} {size} B"
        minimum = 4500 if size == 65536 else 10000
        if row['operations_per_second'] < minimum:
            failures.append(f"{label} operations_per_second: {row['operations_per_second']} < {minimum}")
        if size != 65536 and row['worst_client_p50_us'] > 100:
            failures.append(f"{label} P50: {row['worst_client_p50_us']} > 100 us")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', choices=['relative', 'arm64-q01'],
                        help='check one ipc-reference report, baseline first for relative')
    parser.add_argument('files', type=pathlib.Path, nargs='+')
    args = parser.parse_args()
    if args.check and len(args.files) != 1:
        parser.error('check one interleaved run at a time')
    reports = []
    paired = []
    failures = []
    try:
        for path in args.files:
            data = json.loads(path.read_text())
            if args.check:
                validate_reference(data, args.check)
            for row in paired_ipc(data):
                paired.append(dict(source=str(path), **row))
            for build in data['builds']:
                reports.append(summarize(path, build))
            if args.check == 'relative':
                failures = relative_failures(paired)
            elif args.check == 'arm64-q01':
                failures = q01_failures(reports[0])
                for row in data['builds'][0]['rows']:
                    if row['provider_rss_kib'] > 20480:
                        failures.append(f"{row['ipc_completion']} {row['payload_bytes']} B round "
                                        f"{row['round']} provider RSS: {row['provider_rss_kib']} > 20480 KiB")
        if len({r['driver_source_sha256'] for r in reports}) != 1:
            raise ValueError('different benchmark driver sources')
    except (ValueError, KeyError, TypeError, AttributeError, OSError, OverflowError, AssertionError) as error:
        parser.error(f'invalid benchmark report: {error}')
    result = dict(method='reports: median across runs of the worst client percentile. paired_ipc: median of per-round percentage changes; percentiles are computed from all raw samples in that round.', reports=reports, paired_ipc=paired)
    if args.check:
        result['check'] = dict(mode=args.check, passed=not failures, failures=failures)
        for failure in failures:
            print(f'FAIL {failure}', file=sys.stderr)
    print(json.dumps(result, indent=2, allow_nan=False))
    return int(bool(failures))


if __name__ == '__main__':
    sys.exit(main())
