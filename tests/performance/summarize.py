"""Summarize repeated measurements without pooling percentile estimates."""
import argparse
import collections
import json
from pathlib import Path
import statistics


def summarize(rows):
    groups=collections.defaultdict(list)
    keys=('stack','topic','transport','bytes','concurrency','subscribers','response_timing','daemon_candidate')
    for row in rows:groups[tuple(row.get(k) for k in keys)].append(row)
    result=[]
    for identity,items in groups.items():
        summary={key:value for key,value in zip(keys,identity) if value is not None}
        summary.update(repeats=len(items),failed=sum(bool(i.get('failed')) for i in items),lost=sum(i.get('lost',0) for i in items),
            duplicates=sum(i.get('duplicates',0) for i in items),errors=sum(i.get('errors',0) for i in items),failed_rounds=sum(i.get('failed_rounds',0) for i in items))
        for metric in ['requests_per_second','p50_us','p95_us','p99_us','deliveries_per_second','client_cpu_percent']:
            values=[i[metric] for i in items if i.get(metric) is not None]
            if values:summary[metric]=dict(min=min(values),median=statistics.median(values),max=max(values))
        for metric in ['cpu_percent','cpu_seconds','elapsed_seconds','rss_start_bytes','rss_peak_bytes','rss_end_bytes']:
            values=[i['resources'][metric] for i in items if metric in i.get('resources',{})]
            if values:summary['provider_'+metric]=dict(min=min(values),median=statistics.median(values),max=max(values))
        result.append(summary)
    return result


def udp64_parity(rows):
    """Compare matched rounds, never drop a failed or missing partner."""
    pairs = {}
    for row in rows:
        if (row['topic'], row.get('transport'), row.get('bytes'), row.get('concurrency')) != ('rr', 'udp', 64, 1):
            continue
        stack = row['stack']
        if stack not in ('someipx', 'vsomeip'):
            continue
        if stack == 'vsomeip' and (row.get('routing'), row.get('response_timing')) != ('daemon', 'zero'):
            raise ValueError('vSomeIP must use a separate router and zero response wait')
        if row.get('failed') or row.get('errors') != 0 or row.get('samples') != 1000 or row.get('warmup') != 10:
            raise ValueError('every round must complete 10 warmups and 1000 correct echoes')
        pair = pairs.setdefault(row['repeat'], {})
        if stack in pair:
            raise ValueError('duplicate stack in the same round')
        pair[stack] = row
    if set(pairs) != set(range(len(pairs))) or len(pairs) < 6 or any(len(pair) != 2 for pair in pairs.values()):
        raise ValueError('at least six complete paired rounds required')
    gaps = {key: statistics.median(pair['someipx'][key] - pair['vsomeip'][key] for pair in pairs.values())
            for key in ('p50_us', 'p95_us', 'p99_us')}
    return dict(paired_rounds=len(pairs), median_paired_difference_us=gaps, passed=all(v <= 0 for v in gaps.values()))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('results',type=Path);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--udp64-parity',action='store_true',help='exit nonzero unless all three paired RTT percentiles meet the 64 B UDP target')
    args=p.parse_args()
    rows=json.loads(args.results.read_text())
    result=udp64_parity(rows) if args.udp64_parity else summarize(rows)
    args.output.write_text(json.dumps(result,indent=2)+'\n')
    if args.udp64_parity and not result['passed']:
        raise SystemExit('64 B UDP latency target missed; see '+str(args.output))
