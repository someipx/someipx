#!/usr/bin/env python3
"""Aggregate repeated runs; never pool percentiles from different clients."""
import collections
import hashlib
import json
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


if __name__ == '__main__':
    reports = []
    paired = []
    for name in sys.argv[1:]:
        path = pathlib.Path(name)
        data = json.loads(path.read_text())
        for row in paired_ipc(data):
            paired.append(dict(source=str(path), **row))
        for build in data['builds']:
            reports.append(summarize(path, build))
    assert len({r['driver_source_sha256'] for r in reports}) == 1
    print(json.dumps(dict(method='reports: median across runs of the worst client percentile. paired_ipc: median of per-round percentage changes; percentiles are computed from all raw samples in that round.', reports=reports, paired_ipc=paired), indent=2))
